//! In-process test harness: a server on 127.0.0.1:0 and a minimal session client built on
//! the secure channel `ClientChannel`.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use opcua_rs_address_space::{MethodOptions, ObjectOptions, VariableOptions, VariableValue};
use opcua_rs_crypto::{
    Certificate, OwnCertificateParams, PrivateKey, create_self_signed_certificate, encrypt_user_secret,
};
use opcua_rs_secure_channel::{ChannelSecurity, ClientChannel, ClientChannelConfig};
use opcua_rs_server::*;
use opcua_rs_types::*;

pub use opcua_rs_server::{MessageSecurityMode, SecurityPolicy};

pub const PASSWORD: &str = "password1";
pub const ADMIN_PASSWORD: &str = "admin-password";
pub const NS: &str = "urn:test:ns";

fn hashes() -> &'static (String, String) {
    static H: OnceLock<(String, String)> = OnceLock::new();
    H.get_or_init(|| {
        (
            hash_password(PASSWORD).unwrap(),
            hash_password(ADMIN_PASSWORD).unwrap(),
        )
    })
}

pub fn users() -> UserStore {
    let (u, a) = hashes();
    UserStore::new()
        .with_user_hash("user1", u.clone(), false)
        .with_user_hash("admin", a.clone(), true)
}

/// Client certificate cached for the whole test binary.
pub fn client_identity() -> (Arc<Certificate>, Arc<PrivateKey>) {
    static C: OnceLock<(Arc<Certificate>, Arc<PrivateKey>)> = OnceLock::new();
    C.get_or_init(|| {
        let mut p = OwnCertificateParams::new("urn:localhost:test-client", "test client");
        p.dns_names = vec!["localhost".into()];
        let (c, k) = create_self_signed_certificate(&p).unwrap();
        (Arc::new(c), Arc::new(k))
    })
    .clone()
}

/// Server certificate cached for the whole test binary (generating RSA keys is slow).
pub fn server_identity() -> (Certificate, PrivateKey) {
    static S: OnceLock<(Vec<u8>, String)> = OnceLock::new();
    let (der, pem) = S.get_or_init(|| {
        let mut p = OwnCertificateParams::new("urn:test:server", "test server");
        p.dns_names = vec!["localhost".into()];
        p.ip_addresses = vec!["127.0.0.1".parse().unwrap()];
        let (c, k) = create_self_signed_certificate(&p).unwrap();
        (c.to_der(), k.to_pem().to_string())
    });
    (
        Certificate::from_der(der).unwrap(),
        PrivateKey::from_pem(pem.as_bytes()).unwrap(),
    )
}

/// Node ids of the test namespace.
#[derive(Debug, Clone)]
pub struct TestNodes {
    pub ns: u16,
    pub device: NodeId,
    pub double: NodeId,
    pub read_only: NodeId,
    pub admin_only: NodeId,
    pub bound: NodeId,
    pub folder: NodeId,
    pub add: NodeId,
    pub ranged: NodeId,
    pub text: NodeId,
}

pub struct TestServer {
    pub handle: ServerHandle,
    pub nodes: TestNodes,
    pub _pki: tempfile::TempDir,
    pub bound_counter: Arc<AtomicU32>,
}

impl TestServer {
    pub fn addr(&self) -> std::net::SocketAddr {
        self.handle.local_addr()
    }

    pub fn url(&self) -> String {
        format!("opc.tcp://localhost:{}/test", self.addr().port())
    }

    pub fn set_value(&self, id: &NodeId, v: impl Into<Variant>) {
        self.handle
            .address_space()
            .write()
            .set_value(id, DataValue::new_now(v));
    }
}

pub fn builder(pki: &tempfile::TempDir) -> ServerBuilder {
    let (cert, key) = server_identity();
    Server::builder()
        .application_name("test server")
        .application_uri("urn:test:server")
        .endpoint_url("opc.tcp://127.0.0.1:0/test")
        .advertised_host("localhost")
        .security(SecurityPolicy::None, MessageSecurityMode::None)
        .security(
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
        )
        .pki_dir(pki.path())
        .certificate(cert, key)
        .users(users())
}

/// Default test server (anonymous allowed).
pub async fn start() -> TestServer {
    start_with(|b| b.allow_anonymous(true)).await
}

pub async fn start_with(f: impl FnOnce(ServerBuilder) -> ServerBuilder) -> TestServer {
    let pki = tempfile::tempdir().unwrap();
    let server = f(builder(&pki)).build().unwrap();
    let bound_counter = Arc::new(AtomicU32::new(0));
    let nodes = populate(&server, bound_counter.clone());
    let handle = server.start().await.unwrap();
    if let Some(m) = handle.certificate_manager() {
        m.trust(&client_identity().0).unwrap();
    }
    TestServer {
        handle,
        nodes,
        _pki: pki,
        bound_counter,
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

fn populate(server: &Server, counter: Arc<AtomicU32>) -> TestNodes {
    let mut space = server.address_space().write();
    let ns = space.register_namespace(NS);
    let mut n = space.namespace(ns);
    let device = n
        .add_object(ObjectOptions {
            browse_name: "Device".into(),
            organized_by: Some(ObjectId::ObjectsFolder.into()),
            ..Default::default()
        })
        .unwrap();
    let rw = AccessLevelType::CURRENT_READ | AccessLevelType::CURRENT_WRITE;
    let double = n
        .add_variable(VariableOptions {
            browse_name: "Double".into(),
            component_of: Some(device.clone()),
            data_type: DataTypeId::Double.into(),
            access_level: rw,
            value: VariableValue::Static(DataValue::new_now(0.0f64)),
            ..Default::default()
        })
        .unwrap();
    let read_only = n
        .add_variable(VariableOptions {
            browse_name: "ReadOnly".into(),
            component_of: Some(device.clone()),
            data_type: DataTypeId::Int32.into(),
            access_level: AccessLevelType::CURRENT_READ,
            value: VariableValue::Static(DataValue::new_now(7i32)),
            ..Default::default()
        })
        .unwrap();
    let admin_only = n
        .add_variable(VariableOptions {
            browse_name: "AdminOnly".into(),
            component_of: Some(device.clone()),
            data_type: DataTypeId::Int32.into(),
            access_level: rw,
            user_access_level: Some(AccessLevelType::CURRENT_READ),
            value: VariableValue::Static(DataValue::new_now(1i32)),
            ..Default::default()
        })
        .unwrap();
    let c = counter.clone();
    let bound = n
        .add_variable(VariableOptions {
            browse_name: "Bound".into(),
            component_of: Some(device.clone()),
            data_type: DataTypeId::UInt32.into(),
            access_level: AccessLevelType::CURRENT_READ,
            value: VariableValue::Bound {
                get: Arc::new(move || DataValue::new_now(c.load(Ordering::Relaxed))),
                set: None,
            },
            ..Default::default()
        })
        .unwrap();
    let ranged = n
        .add_variable(VariableOptions {
            browse_name: "Ranged".into(),
            component_of: Some(device.clone()),
            data_type: DataTypeId::Double.into(),
            access_level: rw,
            value: VariableValue::Static(DataValue::new_now(0.0f64)),
            type_definition: Some(VariableTypeId::AnalogItemType.into()),
            ..Default::default()
        })
        .unwrap();
    n.add_property(
        &ranged,
        "EURange",
        DataTypeId::Range.into(),
        Variant::from(ExtensionObject::from_value(Range {
            low: 0.0,
            high: 200.0,
        })),
    )
    .unwrap();
    let text = n
        .add_variable(VariableOptions {
            browse_name: "Text".into(),
            component_of: Some(device.clone()),
            data_type: DataTypeId::String.into(),
            access_level: rw,
            value: VariableValue::Static(DataValue::new_now("hello")),
            ..Default::default()
        })
        .unwrap();
    let folder = n.add_folder(&ObjectId::ObjectsFolder.into(), "Many");
    for i in 0..25 {
        n.add_folder(&folder, &format!("Child{i:02}"));
    }
    let add = n
        .add_method(MethodOptions {
            browse_name: "Add".into(),
            component_of: device.clone(),
            input_arguments: vec![double_arg("a"), double_arg("b")],
            output_arguments: vec![double_arg("sum")],
            handler: Arc::new(|_ctx, args| match args.as_slice() {
                [Variant::Double(a), Variant::Double(b)] => Ok(vec![Variant::Double(a + b)]),
                _ => Err(StatusCode::BAD_INVALID_ARGUMENT),
            }),
            ..Default::default()
        })
        .unwrap();
    TestNodes {
        ns,
        device,
        double,
        read_only,
        admin_only,
        bound,
        folder,
        add,
        ranged,
        text,
    }
}

/// A session client over a raw secure channel.
pub struct Client {
    pub channel: ClientChannel,
    pub token: NodeId,
    pub server_nonce: Vec<u8>,
    pub server_certificate: Option<Certificate>,
    pub policy: SecurityPolicy,
    pub endpoints: Vec<EndpointDescription>,
    handle: AtomicU32,
}

impl Client {
    pub async fn connect(server: &TestServer, policy: SecurityPolicy, mode: MessageSecurityMode) -> Client {
        Self::connect_url(&server.url(), server.handle.certificate().cloned(), policy, mode)
            .await
            .unwrap()
    }

    pub async fn connect_url(
        url: &str,
        server_cert: Option<Certificate>,
        policy: SecurityPolicy,
        mode: MessageSecurityMode,
    ) -> Result<Client, opcua_rs_secure_channel::ChannelError> {
        let security = if policy.is_none() {
            ChannelSecurity::none()
        } else {
            let (c, k) = client_identity();
            ChannelSecurity::new(policy, mode, c, k)
        };
        let mut config = ClientChannelConfig::new(url, security);
        config.server_certificate = server_cert.clone();
        config.request_timeout = Duration::from_secs(15);
        let channel = ClientChannel::connect(config).await?;
        Ok(Client {
            channel,
            token: NodeId::default(),
            server_nonce: Vec::new(),
            server_certificate: server_cert,
            policy,
            endpoints: Vec::new(),
            handle: AtomicU32::new(1),
        })
    }

    pub fn header(&self) -> RequestHeader {
        RequestHeader::new(
            self.token.clone(),
            self.handle.fetch_add(1, Ordering::Relaxed),
            10_000,
        )
    }

    pub async fn send(&self, request: impl Into<ServiceRequest>) -> ServiceResponse {
        self.channel.send(request.into()).await.unwrap()
    }

    pub async fn create_session(&mut self) -> CreateSessionResponse {
        self.create_session_with(60_000.0).await.unwrap()
    }

    pub async fn create_session_with(
        &mut self,
        timeout_ms: f64,
    ) -> Result<CreateSessionResponse, StatusCode> {
        let secure = !self.policy.is_none();
        let (cert, _) = client_identity();
        let request = CreateSessionRequest {
            request_header: self.header(),
            client_description: ApplicationDescription {
                application_uri: "urn:localhost:test-client".into(),
                application_name: "test client".into(),
                application_type: ApplicationType::Client,
                ..Default::default()
            },
            endpoint_url: "opc.tcp://localhost/test".into(),
            session_name: "test session".into(),
            server_uri: UaString::null(),
            client_nonce: ByteString::from(opcua_rs_crypto::random_bytes(32)),
            client_certificate: if secure {
                ByteString::from(cert.to_der())
            } else {
                ByteString::null()
            },
            requested_session_timeout: timeout_ms,
            max_response_message_size: 0,
        };
        match self.send(request).await {
            ServiceResponse::CreateSession(r) => {
                self.token = r.authentication_token.clone();
                self.server_nonce = r.server_nonce.as_bytes().to_vec();
                self.endpoints = r.server_endpoints.clone().unwrap_or_default();
                Ok(*r)
            }
            other => Err(other.service_result()),
        }
    }

    fn client_signature(&self) -> SignatureData {
        if self.policy.is_none() {
            return SignatureData::default();
        }
        let (_, key) = client_identity();
        let mut data = self.server_certificate.as_ref().unwrap().to_der();
        data.extend_from_slice(&self.server_nonce);
        SignatureData {
            algorithm: self.policy.asymmetric_signature_algorithm_uri().into(),
            signature: ByteString::from(self.policy.asymmetric_sign(&key, &data).unwrap()),
        }
    }

    pub async fn activate(&mut self, token: ExtensionObject) -> Result<ActivateSessionResponse, StatusCode> {
        let request = ActivateSessionRequest {
            request_header: self.header(),
            client_signature: self.client_signature(),
            client_software_certificates: None,
            locale_ids: None,
            user_identity_token: token,
            user_token_signature: SignatureData::default(),
        };
        match self.send(request).await {
            ServiceResponse::ActivateSession(r) => {
                self.server_nonce = r.server_nonce.as_bytes().to_vec();
                Ok(*r)
            }
            other => Err(other.service_result()),
        }
    }

    pub async fn activate_anonymous(&mut self) -> Result<ActivateSessionResponse, StatusCode> {
        self.activate(ExtensionObject::from_value(AnonymousIdentityToken {
            policy_id: ANONYMOUS_POLICY_ID.into(),
        }))
        .await
    }

    /// User name token, password encrypted with Basic256Sha256 (the token policy).
    pub fn user_token(&self, user: &str, password: &str) -> ExtensionObject {
        let policy = SecurityPolicy::Basic256Sha256;
        let cert = self.server_certificate.as_ref().unwrap();
        let blob = encrypt_user_secret(policy, cert, password.as_bytes(), &self.server_nonce).unwrap();
        ExtensionObject::from_value(UserNameIdentityToken {
            policy_id: "username_Basic256Sha256".into(),
            user_name: user.into(),
            password: ByteString::from(blob),
            encryption_algorithm: policy.asymmetric_encryption_algorithm_uri().into(),
        })
    }

    pub async fn activate_user(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<ActivateSessionResponse, StatusCode> {
        let token = self.user_token(user, password);
        self.activate(token).await
    }

    /// Connected, session created and activated anonymously over None.
    pub async fn anonymous(server: &TestServer) -> Client {
        let mut c = Client::connect(server, SecurityPolicy::None, MessageSecurityMode::None).await;
        c.create_session().await;
        c.activate_anonymous().await.unwrap();
        c
    }

    pub async fn user(server: &TestServer, user: &str, password: &str) -> Client {
        let mut c = Client::connect(server, SecurityPolicy::None, MessageSecurityMode::None).await;
        c.create_session().await;
        c.activate_user(user, password).await.unwrap();
        c
    }

    pub async fn read(&self, nodes: Vec<ReadValueId>) -> Result<Vec<DataValue>, StatusCode> {
        let r = self
            .send(ReadRequest {
                request_header: self.header(),
                max_age: 0.0,
                timestamps_to_return: TimestampsToReturn::Both,
                nodes_to_read: Some(nodes),
            })
            .await;
        match r {
            ServiceResponse::Read(r) => Ok(r.results.unwrap_or_default()),
            other => Err(other.service_result()),
        }
    }

    pub async fn read_value(&self, id: &NodeId) -> DataValue {
        self.read(vec![ReadValueId::value_of(id.clone())])
            .await
            .unwrap()
            .remove(0)
    }

    pub async fn write_value(&self, id: &NodeId, v: impl Into<Variant>) -> StatusCode {
        let r = self
            .send(WriteRequest {
                request_header: self.header(),
                nodes_to_write: Some(vec![WriteValue {
                    node_id: id.clone(),
                    attribute_id: AttributeId::Value.as_u32(),
                    index_range: UaString::null(),
                    value: DataValue::new(v),
                }]),
            })
            .await;
        match r {
            ServiceResponse::Write(r) => r.results.unwrap()[0],
            other => other.service_result(),
        }
    }

    pub async fn create_subscription(
        &self,
        interval_ms: f64,
        lifetime: u32,
        keep_alive: u32,
    ) -> CreateSubscriptionResponse {
        match self
            .send(CreateSubscriptionRequest {
                request_header: self.header(),
                requested_publishing_interval: interval_ms,
                requested_lifetime_count: lifetime,
                requested_max_keep_alive_count: keep_alive,
                max_notifications_per_publish: 0,
                publishing_enabled: true,
                priority: 0,
            })
            .await
        {
            ServiceResponse::CreateSubscription(r) => *r,
            other => panic!("CreateSubscription failed: {}", other.service_result()),
        }
    }

    pub async fn monitor(
        &self,
        subscription_id: u32,
        node: &NodeId,
        client_handle: u32,
        sampling_ms: f64,
        queue_size: u32,
        filter: ExtensionObject,
    ) -> MonitoredItemCreateResult {
        match self
            .send(CreateMonitoredItemsRequest {
                request_header: self.header(),
                subscription_id,
                timestamps_to_return: TimestampsToReturn::Both,
                items_to_create: Some(vec![MonitoredItemCreateRequest {
                    item_to_monitor: ReadValueId::value_of(node.clone()),
                    monitoring_mode: MonitoringMode::Reporting,
                    requested_parameters: MonitoringParameters {
                        client_handle,
                        sampling_interval: sampling_ms,
                        filter,
                        queue_size,
                        discard_oldest: true,
                    },
                }]),
            })
            .await
        {
            ServiceResponse::CreateMonitoredItems(r) => r.results.unwrap().remove(0),
            other => panic!("CreateMonitoredItems failed: {}", other.service_result()),
        }
    }

    pub fn publish_request(&self, acks: Vec<SubscriptionAcknowledgement>) -> PublishRequest {
        let mut header = self.header();
        header.timeout_hint = 20_000;
        PublishRequest {
            request_header: header,
            subscription_acknowledgements: if acks.is_empty() { None } else { Some(acks) },
        }
    }

    /// One Publish round trip.
    pub async fn publish(
        &self,
        acks: Vec<SubscriptionAcknowledgement>,
    ) -> Result<PublishResponse, StatusCode> {
        match self.send(self.publish_request(acks)).await {
            ServiceResponse::Publish(r) => Ok(*r),
            other => Err(other.service_result()),
        }
    }

    /// Publishes (acknowledging every data message) until `n` data change notifications
    /// for `client_handle` are received or `timeout` expires.
    pub async fn collect(&self, client_handle: u32, n: usize, timeout: Duration) -> Vec<DataValue> {
        let mut values = Vec::new();
        let mut acks = Vec::new();
        let deadline = tokio::time::Instant::now() + timeout;
        while values.len() < n && tokio::time::Instant::now() < deadline {
            // not cancelled on timeout: an abandoned Publish request would swallow a message
            // (the subscriptions of the tests send keep-alives well within the deadline)
            let Ok(r) = self.publish(std::mem::take(&mut acks)).await else {
                break;
            };
            if r.notification_message
                .notification_data
                .as_ref()
                .is_some_and(|d| !d.is_empty())
            {
                acks.push(SubscriptionAcknowledgement {
                    subscription_id: r.subscription_id,
                    sequence_number: r.notification_message.sequence_number,
                });
            }
            values.extend(data_changes(&r.notification_message, client_handle));
        }
        values
    }
}

/// The values of `client_handle` in a notification message.
pub fn data_changes(m: &NotificationMessage, client_handle: u32) -> Vec<DataValue> {
    m.notification_data
        .iter()
        .flatten()
        .filter_map(|eo| {
            eo.decode_inner::<DataChangeNotification>(&DecodingOptions::default())
                .ok()
        })
        .flat_map(|d| d.monitored_items.unwrap_or_default())
        .filter(|n| n.client_handle == client_handle)
        .map(|n| n.value)
        .collect()
}

pub fn double(dv: &DataValue) -> f64 {
    match dv.value {
        Some(Variant::Double(v)) => v,
        ref other => panic!("not a double: {other:?}"),
    }
}

pub fn deadband(kind: u32, value: f64) -> ExtensionObject {
    ExtensionObject::from_value(DataChangeFilter {
        trigger: DataChangeTrigger::StatusValue,
        deadband_type: kind,
        deadband_value: value,
    })
}
