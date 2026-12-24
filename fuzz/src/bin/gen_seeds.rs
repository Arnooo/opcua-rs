//! Writes the seed corpora of every fuzz target into `fuzz/corpus/<target>/`.
//!
//! Sources: the node-opcua recorded packets used by the integration tests
//! (`crates/opcua-rs-types/tests/common/packets.rs`,
//! `crates/opcua-rs-secure-channel/tests/node_opcua_packets.rs`), the custom NodeSet2 fixture,
//! every service message of the standard dictionary (default values, re-encoded) and
//! hand-built messages sealed with the fixed keys of the targets.
//!
//! Run from the repository root or from `fuzz/`:
//! `cargo run --manifest-path fuzz/Cargo.toml --bin gen_seeds`

use std::fs;
use std::path::{Path, PathBuf};

use bytes::{BufMut, BytesMut};
use opcua_rs_crypto::{
    EccCurve, EccSecretOptions, EphemeralKey, KeyType, OwnCertificateParams, SecurityPolicy,
    create_self_signed_certificate, create_self_signed_certificate_for, encrypt_ecc_user_secret_with,
    sign_ephemeral_key,
};
use opcua_rs_fuzz::{COMBINATIONS, ecc_identity, ecc_server_ephemeral, server_identity, symmetric_keys};
use opcua_rs_secure_channel::chunk::{
    AsymmetricSeal, AsymmetricSecurityHeader, ChunkInfo, SYMMETRIC_HEADROOM, seal_asymmetric, seal_symmetric,
};
use opcua_rs_transport::{ChunkType, MessageType, SECURE_MESSAGE_HEADER_SIZE};
use opcua_rs_types::additional_header::{EcdhKey, ecdh_key_header, ecdh_policy_uri_header};
use opcua_rs_types::*;

struct Corpus {
    dir: PathBuf,
    count: usize,
}

impl Corpus {
    fn new(root: &Path, target: &str) -> Self {
        let dir = root.join("corpus").join(target);
        fs::create_dir_all(&dir).expect("create corpus directory");
        Self { dir, count: 0 }
    }

    fn add(&mut self, data: &[u8]) {
        fs::write(self.dir.join(format!("seed-{:04}", self.count)), data).expect("write seed");
        self.count += 1;
    }
}

/// Parse a node-opcua `makeBufferFromTrace` dump (`00000000: 4f 50 ...   ascii`).
fn from_trace(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for line in s.lines() {
        let mut tokens = line.split_whitespace();
        match tokens.next() {
            Some(t) if t.ends_with(':') && t.len() == 9 => {}
            _ => continue,
        }
        out.extend(
            tokens
                .take(32)
                .take_while(|t| t.len() == 2 && t.bytes().all(|b| b.is_ascii_hexdigit()))
                .filter_map(|t| u8::from_str_radix(t, 16).ok()),
        );
    }
    out
}

/// All `const X: &str = ...;` packets of a test source file (traces and plain hex strings).
fn packets_of(file: &Path) -> Vec<Vec<u8>> {
    let Ok(src) = fs::read_to_string(file) else {
        eprintln!("warning: {} not found", file.display());
        return Vec::new();
    };
    let mut out = Vec::new();
    for part in src.split("const ").skip(1) {
        let Some(end) = part.find(';') else { continue };
        let body = &part[..end];
        if !body.contains("&str") {
            continue;
        }
        let trace = from_trace(body);
        if !trace.is_empty() {
            out.push(trace);
            continue;
        }
        if let (Some(a), Some(b)) = (body.find('"'), body.rfind('"')) {
            let hex = &body[a + 1..b];
            if a < b && hex.len() % 2 == 0 && !hex.is_empty() && hex.bytes().all(|c| c.is_ascii_hexdigit()) {
                out.push(
                    (0..hex.len())
                        .step_by(2)
                        .filter_map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
                        .collect(),
                );
            }
        }
    }
    out
}

/// The service body (type id + message) of a recorded MSG / CLO / OPN (None) chunk.
fn service_body(chunk: &[u8]) -> Option<Vec<u8>> {
    match chunk.get(..3)? {
        b"MSG" | b"CLO" => chunk.get(SYMMETRIC_HEADROOM..).map(<[u8]>::to_vec),
        b"OPN" => {
            let (_, len) = AsymmetricSecurityHeader::decode(chunk.get(SECURE_MESSAGE_HEADER_SIZE..)?).ok()?;
            chunk
                .get(SECURE_MESSAGE_HEADER_SIZE + len + 8..)
                .map(<[u8]>::to_vec)
        }
        _ => None,
    }
}

fn enc<T: BinaryEncode>(v: &T) -> Vec<u8> {
    encode_to_vec(v).expect("encode seed")
}

fn sample_variants() -> Vec<Variant> {
    let node = NodeId::string(2, "Pump1");
    let mut v = vec![
        Variant::Empty,
        Variant::from(true),
        Variant::from(-3i8),
        Variant::from(200u8),
        Variant::from(-300i16),
        Variant::from(60_000u16),
        Variant::from(-70_000i32),
        Variant::from(4_000_000_000u32),
        Variant::from(-5i64),
        Variant::from(u64::MAX),
        Variant::from(1.5f32),
        Variant::from(2.5f64),
        Variant::from("text"),
        Variant::from(DateTime::now()),
        Variant::from(NodeId::guid(
            1,
            "72962B91-FA75-4AE6-8D28-B404DC7DAF63".parse().expect("guid"),
        )),
        Variant::from(ByteString::from(vec![1, 2, 3])),
        Variant::from(node.clone()),
        Variant::from(StatusCode::BAD_NODE_ID_UNKNOWN),
        Variant::from(QualifiedName::new(1, "Name")),
        Variant::from(LocalizedText::new("en", "hello")),
        Variant::from(vec![1i32, 2, 3]),
        Variant::from(vec![1.0f64, 2.0]),
        Variant::from(vec![UaString::from("a"), UaString::null()]),
        Variant::from(vec![
            Variant::Int32(1),
            Variant::from("x"),
            Variant::from(vec![2u8, 3]),
        ]),
        Variant::from_structure(ReadValueId::value_of(node.clone())),
        Variant::from(ExtensionObject::from_binary(
            NodeId::numeric(2, 5001),
            vec![1, 2, 3, 4],
        )),
        Variant::from(DataValue::new(7i32).with_status(StatusCode::UNCERTAIN_INITIAL_VALUE)),
    ];
    if let Ok(m) = Variant::matrix(ArrayValues::Int32(vec![1, 2, 3, 4, 5, 6]), vec![2, 3]) {
        v.push(m);
    }
    v
}

fn sample_diagnostic() -> DiagnosticInfo {
    DiagnosticInfo {
        symbolic_id: Some(1),
        namespace_uri: Some(2),
        locale: Some(3),
        localized_text: Some(4),
        additional_info: Some("info".into()),
        inner_status_code: Some(StatusCode::BAD_INTERNAL_ERROR),
        inner_diagnostic_info: Some(Box::new(DiagnosticInfo {
            symbolic_id: Some(5),
            ..DiagnosticInfo::null()
        })),
    }
}

fn sample_requests() -> Vec<ServiceRequest> {
    let node = NodeId::numeric(0, 2258);
    let user = UserNameIdentityToken {
        policy_id: "username_Basic256Sha256".into(),
        user_name: "user1".into(),
        password: ByteString::from(b"password".to_vec()),
        encryption_algorithm: UaString::null(),
    };
    let filter = DataChangeFilter {
        trigger: DataChangeTrigger::StatusValue,
        deadband_type: 1,
        deadband_value: 0.5,
    };
    vec![
        ReadRequest {
            nodes_to_read: Some(vec![
                ReadValueId::value_of(node.clone()),
                ReadValueId::new(NodeId::numeric(0, 85), AttributeId::BrowseName),
            ]),
            ..Default::default()
        }
        .into(),
        WriteRequest {
            nodes_to_write: Some(vec![WriteValue {
                node_id: NodeId::string(1, "Double"),
                attribute_id: AttributeId::Value.as_u32(),
                index_range: UaString::null(),
                value: DataValue::new(3.25f64),
            }]),
            ..Default::default()
        }
        .into(),
        BrowseRequest {
            nodes_to_browse: Some(vec![BrowseDescription {
                node_id: NodeId::numeric(0, 85),
                browse_direction: BrowseDirection::Both,
                reference_type_id: NodeId::numeric(0, 33),
                include_subtypes: true,
                node_class_mask: 0,
                result_mask: 63,
            }]),
            requested_max_references_per_node: 2,
            ..Default::default()
        }
        .into(),
        TranslateBrowsePathsToNodeIdsRequest {
            browse_paths: Some(vec![BrowsePath {
                starting_node: NodeId::numeric(0, 84),
                relative_path: RelativePath {
                    elements: Some(vec![RelativePathElement {
                        reference_type_id: NodeId::numeric(0, 33),
                        is_inverse: false,
                        include_subtypes: true,
                        target_name: QualifiedName::new(0, "Objects"),
                    }]),
                },
            }]),
            ..Default::default()
        }
        .into(),
        CallRequest {
            methods_to_call: Some(vec![CallMethodRequest {
                object_id: NodeId::numeric(0, 2253),
                method_id: NodeId::numeric(0, 11492),
                input_arguments: Some(vec![Variant::from(1u32)]),
            }]),
            ..Default::default()
        }
        .into(),
        CreateSubscriptionRequest {
            requested_publishing_interval: 100.0,
            requested_lifetime_count: 30,
            requested_max_keep_alive_count: 10,
            max_notifications_per_publish: 100,
            publishing_enabled: true,
            ..Default::default()
        }
        .into(),
        CreateMonitoredItemsRequest {
            subscription_id: 1,
            timestamps_to_return: TimestampsToReturn::Both,
            items_to_create: Some(vec![MonitoredItemCreateRequest {
                item_to_monitor: ReadValueId::value_of(node.clone()),
                monitoring_mode: MonitoringMode::Reporting,
                requested_parameters: MonitoringParameters {
                    client_handle: 1,
                    sampling_interval: 100.0,
                    filter: ExtensionObject::from_message(&filter),
                    queue_size: 10,
                    discard_oldest: true,
                },
            }]),
            ..Default::default()
        }
        .into(),
        PublishRequest::default().into(),
        BrowseNextRequest {
            continuation_points: Some(vec![ByteString::from(vec![0; 16])]),
            ..Default::default()
        }
        .into(),
        ActivateSessionRequest {
            user_identity_token: ExtensionObject::from_message(&user),
            ..Default::default()
        }
        .into(),
        ActivateSessionRequest {
            user_identity_token: ExtensionObject::from_message(&AnonymousIdentityToken {
                policy_id: "anonymous".into(),
            }),
            ..Default::default()
        }
        .into(),
    ]
}

/// Every request / response of the standard dictionary with default values.
fn all_service_messages() -> (Vec<ServiceRequest>, Vec<ServiceResponse>) {
    let opts = DecodingOptions::default();
    let zeros = [0u8; 512];
    let (mut requests, mut responses) = (Vec::new(), Vec::new());
    for id in 0..32_000u32 {
        let Some(name) = type_name_by_encoding_id(id) else {
            continue;
        };
        let mut buf = encode_to_vec(&NodeId::numeric(0, id)).expect("node id");
        buf.extend_from_slice(&zeros);
        if name.ends_with("Request") {
            if let Ok(r) = ServiceRequest::decode_with_type_id(&mut Decoder::new(&buf, &opts)) {
                requests.push(r);
            }
        } else if (name.ends_with("Response") || name == "ServiceFault")
            && let Ok(r) = ServiceResponse::decode_with_type_id(&mut Decoder::new(&buf, &opts))
        {
            responses.push(r);
        }
    }
    (requests, responses)
}

/// One filter per operator, plus a nested one with typical select clauses.
fn event_filters() -> Vec<EventFilter> {
    let clause = |path: &str| SimpleAttributeOperand {
        type_definition_id: ObjectTypeId::BaseEventType.into(),
        browse_path: Some(path.split('.').map(QualifiedName::from).collect()),
        attribute_id: AttributeId::Value.as_u32(),
        index_range: UaString::null(),
    };
    let field = |path: &str| ExtensionObject::from_value(clause(path));
    let lit = |v: Variant| ExtensionObject::from_value(LiteralOperand { value: v });
    let elem = |index: u32| ExtensionObject::from_value(ElementOperand { index });
    let element = |op: FilterOperator, operands: Vec<ExtensionObject>| ContentFilterElement {
        filter_operator: op,
        filter_operands: Some(operands),
    };
    let string_type = Variant::from(NodeId::from(DataTypeId::String));
    let alarm_type = Variant::from(NodeId::from(ObjectTypeId::AlarmConditionType));
    use FilterOperator as O;
    let wheres = vec![
        vec![],
        vec![element(
            O::Equals,
            vec![field("Severity"), lit(Variant::Int32(500))],
        )],
        vec![element(O::IsNull, vec![field("AckedState.Id")])],
        vec![element(
            O::GreaterThan,
            vec![field("Severity"), lit(Variant::Double(1.5))],
        )],
        vec![element(
            O::LessThan,
            vec![field("Time"), lit(Variant::DateTime(DateTime::now()))],
        )],
        vec![element(
            O::Like,
            vec![field("Message"), lit(Variant::from("%[a-f]_\\[%"))],
        )],
        vec![element(O::Like, vec![field("Message"), field("SourceName")])],
        vec![element(
            O::Between,
            vec![
                field("Severity"),
                lit(Variant::Byte(1)),
                lit(Variant::from("900")),
            ],
        )],
        vec![element(
            O::InList,
            vec![
                field("Severity"),
                lit(Variant::UInt16(1)),
                lit(Variant::UInt16(500)),
            ],
        )],
        vec![element(O::OfType, vec![lit(alarm_type.clone())])],
        vec![
            element(O::Like, vec![elem(1), lit(Variant::from("5%"))]),
            element(O::Cast, vec![field("Severity"), lit(string_type)]),
        ],
        vec![
            element(O::Equals, vec![elem(1), elem(2)]),
            element(O::BitwiseAnd, vec![field("Severity"), lit(Variant::UInt16(4))]),
            element(O::BitwiseOr, vec![field("AttributeId"), lit(Variant::UInt16(4))]),
        ],
        vec![
            element(O::Or, vec![elem(1), elem(2)]),
            element(O::And, vec![elem(3), elem(4)]),
            element(O::Not, vec![elem(3)]),
            element(O::OfType, vec![lit(alarm_type)]),
            element(
                O::GreaterThanOrEqual,
                vec![field("Severity"), lit(Variant::UInt16(500))],
            ),
        ],
    ];
    let condition_id = SimpleAttributeOperand {
        type_definition_id: ObjectTypeId::ConditionType.into(),
        browse_path: None,
        attribute_id: AttributeId::NodeId.as_u32(),
        index_range: UaString::null(),
    };
    let range = SimpleAttributeOperand {
        index_range: "0:1".into(),
        ..clause("OldValue")
    };
    wheres
        .into_iter()
        .map(|elements| EventFilter {
            select_clauses: Some(vec![
                clause("EventId"),
                clause("Message"),
                clause("ActiveState.Id"),
                condition_id.clone(),
                range.clone(),
            ]),
            where_clause: ContentFilter {
                elements: Some(elements),
            },
        })
        .collect()
}

fn symmetric_chunk(
    message_type: MessageType,
    chunk_type: ChunkType,
    policy: SecurityPolicy,
    mode: opcua_rs_crypto::MessageSecurityMode,
    body: &[u8],
) -> Vec<u8> {
    let mut buf = BytesMut::with_capacity(SYMMETRIC_HEADROOM + body.len() + 64);
    buf.put_bytes(0, SYMMETRIC_HEADROOM);
    buf.put_slice(body);
    let info = ChunkInfo {
        message_type,
        chunk_type,
        channel_id: 7,
        token_id: 1,
        sequence_number: 42,
        request_id: 3,
    };
    seal_symmetric(&mut buf, &info, policy, mode, &symmetric_keys(policy)).expect("seal");
    buf.to_vec()
}

fn main() {
    let here = std::env::current_dir().expect("cwd");
    let fuzz = if here.join("fuzz_targets").is_dir() {
        here.clone()
    } else {
        here.join("fuzz")
    };
    let repo = fuzz.parent().expect("repository root").to_path_buf();

    let mut packets = packets_of(&repo.join("crates/opcua-rs-types/tests/common/packets.rs"));
    packets.extend(packets_of(
        &repo.join("crates/opcua-rs-secure-channel/tests/node_opcua_packets.rs"),
    ));
    let (mut requests, responses) = all_service_messages();
    requests.extend(sample_requests());
    let recorded_bodies: Vec<Vec<u8>> = packets.iter().filter_map(|p| service_body(p)).collect();

    Corpus::new(&fuzz, "mdns_packets").add(&opcua_rs_discovery::mdns::fuzz_seed());

    // (a) service messages
    let mut c = Corpus::new(&fuzz, "service_messages");
    for b in &recorded_bodies {
        c.add(b);
    }
    for r in &requests {
        c.add(&enc(r));
    }
    for r in &responses {
        c.add(&enc(r));
    }
    let read_response: ServiceResponse = ReadResponse {
        results: Some(sample_variants().into_iter().map(DataValue::new).collect()),
        diagnostic_infos: Some(vec![sample_diagnostic()]),
        ..Default::default()
    }
    .into();
    c.add(&enc(&read_response));
    println!("service_messages: {} seeds", c.count);

    // event filters: limits selector byte + EventFilter
    let mut c = Corpus::new(&fuzz, "event_filter");
    for f in event_filters() {
        for selector in [0u8, 1] {
            c.add(&[&[selector][..], &enc(&f)].concat());
        }
    }
    println!("event_filter: {} seeds", c.count);

    // (b) built-in types: selector byte + value
    let mut c = Corpus::new(&fuzz, "builtin_types");
    for v in sample_variants() {
        c.add(&[&[0u8][..], &enc(&v)].concat());
        c.add(
            &[
                &[1u8][..],
                &enc(&DataValue::new(v.clone()).with_source_timestamp(DateTime::now())),
            ]
            .concat(),
        );
    }
    let eo = ExtensionObject::from_message(&ReadValueId::value_of(NodeId::numeric(0, 85)));
    c.add(&[&[2u8][..], &enc(&eo)].concat());
    c.add(&[&[3u8][..], &enc(&sample_diagnostic())].concat());
    c.add(&[&[4u8][..], &enc(&NodeId::opaque(3, vec![1, 2, 3]))].concat());
    let expanded = ExpandedNodeId {
        node_id: NodeId::string(1, "x"),
        namespace_uri: "urn:x".into(),
        server_index: 2,
    };
    c.add(&[&[5u8][..], &enc(&expanded)].concat());
    c.add(&[&[6u8][..], &enc(&LocalizedText::new("en", "t"))].concat());
    c.add(&[&[7u8][..], &enc(&QualifiedName::new(2, "q"))].concat());
    c.add(&[&[8u8][..], &enc(&Some(sample_variants()))].concat());
    println!("builtin_types: {} seeds", c.count);

    // (c) transport: framing (selector even) and assembler sequences (selector odd)
    let mut c = Corpus::new(&fuzz, "transport");
    for p in &packets {
        c.add(&[&[0u8][..], p].concat());
        c.add(&[&[40u8][..], p].concat());
    }
    let all: Vec<u8> = packets.iter().take(4).flatten().copied().collect();
    c.add(&[&[0u8][..], &all].concat());
    c.add(&[
        1, 0x01, 2, b'a', b'b', 0x01, 1, b'c', 0x11, 1, b'd', 0x22, 1, b'e', 0x12, 0,
    ]);
    println!("transport: {} seeds", c.count);

    // packet analyser: raw packets, services alone, hexadecimal text
    let mut c = Corpus::new(&fuzz, "decode");
    for p in &packets {
        c.add(&[&[0u8][..], p].concat());
        let text: String = p.iter().map(|b| format!("{b:02x} ")).collect();
        c.add(&[&[2u8][..], text.as_bytes()].concat());
    }
    for r in &requests {
        c.add(&[&[0u8][..], &enc(r)].concat());
    }
    c.add(&[&[0u8][..], &all].concat());
    println!("decode: {} seeds", c.count);

    // (d) symmetric chunks sealed with the fixed keys of the target
    let mut c = Corpus::new(&fuzz, "symmetric_open");
    let body = recorded_bodies
        .first()
        .cloned()
        .unwrap_or_else(|| vec![1, 0, 0xac, 1]);
    for (i, (policy, mode)) in COMBINATIONS.iter().enumerate() {
        let sel = u8::try_from(i).expect("selector");
        for (t, ct) in [
            (MessageType::Message, ChunkType::Final),
            (MessageType::Message, ChunkType::Intermediate),
            (MessageType::CloseSecureChannel, ChunkType::Final),
        ] {
            c.add(&[&[sel][..], &symmetric_chunk(t, ct, *policy, *mode, &body)].concat());
        }
        c.add(
            &[
                &[sel][..],
                &symmetric_chunk(MessageType::Message, ChunkType::Final, *policy, *mode, &[]),
            ]
            .concat(),
        );
    }
    println!("symmetric_open: {} seeds", c.count);

    // (e) OpenSecureChannel requests sealed for the fixed server key
    let mut c = Corpus::new(&fuzz, "asymmetric_open");
    for p in packets.iter().filter(|p| p.starts_with(b"OPN")) {
        c.add(p);
    }
    let mut params = OwnCertificateParams::new("urn:localhost:opcua-rs:fuzz-client", "fuzz client");
    params.dns_names = vec!["localhost".into()];
    let (client_cert, client_key) = create_self_signed_certificate(&params).expect("client certificate");
    let (server_cert, _) = server_identity();
    let open: ServiceRequest = OpenSecureChannelRequest {
        request_type: SecurityTokenRequestType::Issue,
        security_mode: opcua_rs_types::MessageSecurityMode::SignAndEncrypt,
        client_nonce: ByteString::from(vec![0x33; 32]),
        requested_lifetime: 60_000,
        ..Default::default()
    }
    .into();
    let open_body = enc(&open);
    for policy in SecurityPolicy::ALL {
        let seal = AsymmetricSeal {
            channel_id: 0,
            sequence_number: 1,
            request_id: 1,
            policy,
            sender_certificate: Some(&client_cert),
            sender_key: Some(&client_key),
            receiver_certificate: Some(server_cert),
        };
        if let Ok(chunk) = seal_asymmetric(&seal, &open_body, 65_536) {
            c.add(&chunk);
        }
    }
    println!("asymmetric_open: {} seeds", c.count);

    // (e') ECC OpenSecureChannel requests (signed only), nonces = ephemeral public keys
    let mut c = Corpus::new(&fuzz, "ecc_open");
    let (ecc_cert, ecc_key) = ecc_identity();
    let p384 = create_self_signed_certificate_for(&params, KeyType::Ecc(EccCurve::NistP384))
        .expect("P-384 certificate");
    for (policy, curve, cert, key) in [
        (SecurityPolicy::EccNistP256, EccCurve::NistP256, ecc_cert, ecc_key),
        (SecurityPolicy::EccNistP384, EccCurve::NistP384, &p384.0, &p384.1),
    ] {
        for (mode, nonce) in [
            (
                opcua_rs_types::MessageSecurityMode::Sign,
                EphemeralKey::generate(curve).expect("key").public_key().to_vec(),
            ),
            (
                opcua_rs_types::MessageSecurityMode::SignAndEncrypt,
                EphemeralKey::generate(curve).expect("key").public_key().to_vec(),
            ),
            (
                opcua_rs_types::MessageSecurityMode::Sign,
                vec![0x11; curve.public_key_size()],
            ),
        ] {
            let open: ServiceRequest = OpenSecureChannelRequest {
                request_type: SecurityTokenRequestType::Issue,
                security_mode: mode,
                client_nonce: ByteString::from(nonce),
                requested_lifetime: 60_000,
                ..Default::default()
            }
            .into();
            let seal = AsymmetricSeal {
                channel_id: 0,
                sequence_number: 0,
                request_id: 1,
                policy,
                sender_certificate: Some(cert),
                sender_key: Some(key),
                receiver_certificate: Some(cert),
            };
            if let Ok(chunk) = seal_asymmetric(&seal, &enc(&open), 65_536) {
                c.add(&chunk);
            }
        }
    }
    println!("ecc_open: {} seeds", c.count);

    // (e'') EccEncryptedSecret for the fixed receiver key, signed by the fixed identity
    let mut c = Corpus::new(&fuzz, "ecc_secret");
    let receiver = ecc_server_ephemeral(EccCurve::NistP256);
    for secret in [&b""[..], b"password", &[0x41; 100][..]] {
        for chain in [None, Some(ecc_cert.as_der())] {
            let blob = encrypt_ecc_user_secret_with(
                SecurityPolicy::EccNistP256,
                ecc_key,
                chain,
                receiver.public_key(),
                secret,
                &[0x5c; 32],
                &EccSecretOptions {
                    sender_key: None,
                    signing_time: Some(0),
                },
            )
            .expect("EccEncryptedSecret");
            c.add(&blob);
        }
    }
    println!("ecc_secret: {} seeds", c.count);

    // (e''') additional headers of CreateSession / ActivateSession (first byte: limits)
    let mut c = Corpus::new(&fuzz, "additional_header");
    let signature = sign_ephemeral_key(SecurityPolicy::EccNistP256, ecc_key, &receiver).expect("signature");
    for header in [
        ExtensionObject::null(),
        ecdh_policy_uri_header(SecurityPolicy::EccNistP256.uri()),
        ecdh_key_header(EcdhKey::Refused(StatusCode::BAD_SECURITY_POLICY_REJECTED)),
        ecdh_key_header(EcdhKey::Key {
            public_key: receiver.public_key().to_vec().into(),
            signature: signature.into(),
        }),
    ] {
        for limits in [0u8, 1] {
            let mut seed = vec![limits];
            seed.extend(enc(&header));
            c.add(&seed);
        }
    }
    println!("additional_header: {} seeds", c.count);

    // (e4) trust lists: a self-signed certificate in each list, then CRLs that are not
    let mut c = Corpus::new(&fuzz, "trust_list");
    let der = || Some(vec![ByteString::from(ecc_cert.to_der())]);
    let crl = || Some(vec![ByteString::from(vec![0x30, 0])]);
    for specified_lists in [0, 1, 4, 5, 15, 16] {
        for (certificates, crls) in [(None, None), (der(), None), (der(), crl())] {
            c.add(&enc(&TrustListDataType {
                specified_lists,
                trusted_certificates: certificates.clone(),
                trusted_crls: crls.clone(),
                issuer_certificates: certificates,
                issuer_crls: crls,
            }));
        }
    }
    println!("trust_list: {} seeds", c.count);

    // (f) text
    let mut c = Corpus::new(&fuzz, "text_parsing");
    for s in [
        "i=85",
        "ns=2;s=Pump1",
        "ns=1;g=72962B91-FA75-4AE6-8D28-B404DC7DAF63",
        "ns=3;b=AQID",
        "svr=1;nsu=urn:x;s=y",
        "nsu=http://opcfoundation.org/UA/;i=2258",
        "ObjectsFolder",
        "2:Name",
        "72962B91-FA75-4AE6-8D28-B404DC7DAF63",
        "/Objects/Server.ServerStatus.CurrentTime",
        "<HasComponent>2:Pump/<!#HasChild>Speed",
        "<ns=0;i=47>Name&/x",
    ] {
        c.add(s.as_bytes());
    }
    println!("text_parsing: {} seeds", c.count);

    // (f2) OPC UA JSON: selector byte (type | 0x80 for small limits) + document
    let mut c = Corpus::new(&fuzz, "json_decode");
    let jctx =
        json::JsonContext::with_namespaces(["http://opcfoundation.org/UA/", "urn:fuzz:1", "urn:fuzz:2"]);
    let samples: Vec<(u8, String)> = {
        let mut v = Vec::new();
        for e in [
            json::JsonEncoding::Compact,
            json::JsonEncoding::Verbose,
            json::JsonEncoding::Reversible,
        ] {
            let variants = [
                Variant::Double(1.5),
                Variant::from("text"),
                Variant::from(vec![1i32, 2, 3]),
                Variant::from(NodeId::string(1, "Temp")),
                Variant::from_structure(Range { low: 0.0, high: 1.0 }),
                Variant::from(vec![
                    Variant::Int64(-1),
                    Variant::from(LocalizedText::new("en", "x")),
                ]),
            ];
            for x in &variants {
                if let Ok(s) = json::to_json_string(x, e, &jctx) {
                    v.push((0, s));
                }
            }
            let dv = DataValue::new_now(2.5f64).with_status(StatusCode::UNCERTAIN_INITIAL_VALUE);
            if let Ok(s) = json::to_json_string(&dv, e, &jctx) {
                v.push((1, s));
            }
            let rr = ReadRequest {
                nodes_to_read: Some(vec![ReadValueId::value_of(NodeId::numeric(0, 2258))]),
                ..Default::default()
            };
            if let Ok(s) = json::to_json_string(&ExtensionObject::from_value(rr.clone()), e, &jctx) {
                v.push((2, s));
            }
            if let Ok(s) = json::to_json_string(&rr, e, &jctx) {
                v.push((3, s));
            }
        }
        v
    };
    for (selector, s) in samples {
        for small in [0u8, 0x80] {
            let mut seed = vec![selector | small];
            seed.extend_from_slice(s.as_bytes());
            c.add(&seed);
        }
    }
    println!("json_decode: {} seeds", c.count);

    // (g) NodeSet2 XML
    let mut c = Corpus::new(&fuzz, "nodeset_xml");
    if let Ok(xml) = fs::read(repo.join("crates/opcua-rs-address-space/tests/fixtures/custom.NodeSet2.xml")) {
        c.add(&xml);
    }
    c.add(
        br#"<?xml version="1.0" encoding="utf-8"?>
<UANodeSet xmlns="http://opcfoundation.org/UA/2011/03/UANodeSet.xsd">
  <NamespaceUris><Uri>urn:fuzz</Uri></NamespaceUris>
  <Aliases><Alias Alias="Double">i=11</Alias><Alias Alias="Organizes">i=35</Alias></Aliases>
  <UAVariable NodeId="ns=1;i=1" BrowseName="1:V" DataType="Double" ValueRank="1" ArrayDimensions="2">
    <DisplayName>V</DisplayName>
    <References><Reference ReferenceType="Organizes" IsForward="false">i=85</Reference></References>
    <Value><ListOfDouble xmlns="http://opcfoundation.org/UA/2008/02/Types.xsd"><Double>1</Double><Double>2</Double></ListOfDouble></Value>
  </UAVariable>
</UANodeSet>"#,
    );
    println!("nodeset_xml: {} seeds", c.count);

    // (h) server requests: flag byte + request
    let mut c = Corpus::new(&fuzz, "server_requests");
    for r in &requests {
        c.add(&[&[0u8][..], &enc(r)].concat());
    }
    for r in history_requests() {
        c.add(&[&[0u8][..], &enc(&r)].concat());
    }
    let sequence: Vec<Vec<u8>> = optional_requests().iter().map(|r| enc(r)).collect();
    for s in sequence.windows(3) {
        c.add(&[&[0u8][..], &s.concat()].concat());
    }
    println!("server_requests: {} seeds", c.count);

    // (i) history: page count + request
    let mut c = Corpus::new(&fuzz, "history_read");
    for r in history_requests() {
        c.add(&[&[2u8][..], &enc(&r)].concat());
    }
    println!("history_read: {} seeds", c.count);
}

/// One HistoryRead or HistoryUpdate request per kind of details, on the nodes of the
/// `history_read` target.
fn history_requests() -> Vec<ServiceRequest> {
    let t = |s: i64| DateTime::from_unix_millis(s * 1000);
    let node = |i| NodeId::numeric(1, i);
    let mut reads = Vec::new();
    for (start, end, n, bounds, modified) in [
        (0, 200, 0, true, false),
        (150, 10, 20, false, false),
        (0, 200, 5, false, true),
        (50, 50, 0, true, false),
    ] {
        reads.push(ExtensionObject::from_message(&ReadRawModifiedDetails {
            is_read_modified: modified,
            start_time: t(start),
            end_time: t(end),
            num_values_per_node: n,
            return_bounds: bounds,
        }));
    }
    reads.push(ExtensionObject::from_message(&ReadAtTimeDetails {
        req_times: Some(vec![t(5), t(-5), t(1000), DateTime::from_unix_millis(7_500)]),
        use_simple_bounds: true,
    }));
    reads.push(ExtensionObject::from_message(&ReadAnnotationDataDetails {
        req_times: Some(vec![t(5)]),
    }));
    for id in (2341..=2364)
        .chain(11285..=11308)
        .chain(11426..=11429)
        .chain(11505..=11507)
    {
        reads.push(ExtensionObject::from_message(&ReadProcessedDetails {
            start_time: t(if id % 2 == 0 { -10 } else { 250 }),
            end_time: t(if id % 2 == 0 { 250 } else { 0 }),
            processing_interval: 7_000.0,
            aggregate_type: Some(vec![NodeId::numeric(0, id)]),
            aggregate_configuration: AggregateConfiguration {
                use_server_capabilities_defaults: id % 3 == 0,
                percent_data_bad: 50,
                percent_data_good: 60,
                ..Default::default()
            },
        }));
    }
    let mut out = Vec::new();
    for d in reads {
        for i in 1..=3 {
            out.push(
                HistoryReadRequest {
                    history_read_details: d.clone(),
                    timestamps_to_return: TimestampsToReturn::Both,
                    nodes_to_read: Some(vec![HistoryReadValueId {
                        node_id: node(i),
                        ..Default::default()
                    }]),
                    ..Default::default()
                }
                .into(),
            );
        }
    }
    let values = Some(vec![DataValue::new(1.5).with_source_timestamp(t(500))]);
    out.push(
        HistoryUpdateRequest {
            history_update_details: Some(vec![
                ExtensionObject::from_message(&UpdateDataDetails {
                    node_id: node(1),
                    perform_insert_replace: PerformUpdateType::Update,
                    update_values: values.clone(),
                }),
                ExtensionObject::from_message(&UpdateStructureDataDetails {
                    node_id: node(1),
                    perform_insert_replace: PerformUpdateType::Remove,
                    update_values: values,
                }),
                ExtensionObject::from_message(&DeleteRawModifiedDetails {
                    node_id: node(1),
                    is_delete_modified: true,
                    start_time: t(0),
                    end_time: t(3),
                }),
                ExtensionObject::from_message(&DeleteAtTimeDetails {
                    node_id: node(1),
                    req_times: Some(vec![t(500)]),
                }),
            ]),
            ..Default::default()
        }
        .into(),
    );
    out
}

/// Requests using the optional features of the `server_requests` target.
fn optional_requests() -> Vec<ServiceRequest> {
    let double = NodeId::numeric(1, 1);
    let monitor = |node: NodeId, attribute: AttributeId, filter: ExtensionObject| {
        let mut item = ReadValueId::value_of(node);
        item.attribute_id = attribute.as_u32();
        ServiceRequest::from(CreateMonitoredItemsRequest {
            timestamps_to_return: TimestampsToReturn::Both,
            items_to_create: Some(vec![MonitoredItemCreateRequest {
                item_to_monitor: item,
                monitoring_mode: MonitoringMode::Reporting,
                requested_parameters: MonitoringParameters {
                    client_handle: 1,
                    sampling_interval: 50.0,
                    filter,
                    queue_size: 10,
                    discard_oldest: true,
                },
            }]),
            ..Default::default()
        })
    };
    let call = |object: NodeId, method: MethodId, args: Vec<Variant>| {
        ServiceRequest::from(CallRequest {
            methods_to_call: Some(vec![CallMethodRequest {
                object_id: object,
                method_id: method.into(),
                input_arguments: Some(args),
            }]),
            ..Default::default()
        })
    };
    let field = |name: &str| SimpleAttributeOperand {
        type_definition_id: ObjectTypeId::BaseEventType.into(),
        browse_path: Some(vec![name.into()]),
        attribute_id: 13,
        index_range: UaString::null(),
    };
    let events = EventFilter {
        select_clauses: Some(vec![field("EventId"), field("Message"), field("Severity")]),
        where_clause: ContentFilter::default(),
    };
    let average = AggregateFilter {
        aggregate_type: NodeId::numeric(0, 2342),
        processing_interval: 100.0,
        ..Default::default()
    };
    let write = |v: f64| {
        ServiceRequest::from(WriteRequest {
            nodes_to_write: Some(vec![WriteValue {
                node_id: double.clone(),
                attribute_id: 13,
                index_range: UaString::null(),
                value: DataValue::new(v),
            }]),
            ..Default::default()
        })
    };
    let added = NodeId::numeric(1, 5000);
    let add = AddNodesRequest {
        nodes_to_add: Some(vec![AddNodesItem {
            parent_node_id: ExpandedNodeId::new(ObjectId::ObjectsFolder.node_id()),
            reference_type_id: ReferenceTypeId::Organizes.into(),
            requested_new_node_id: ExpandedNodeId::new(added.clone()),
            browse_name: "New".into(),
            node_class: NodeClass::Object,
            node_attributes: ExtensionObject::null(),
            type_definition: ExpandedNodeId::new(ObjectTypeId::FileType.node_id()),
        }]),
        ..Default::default()
    };
    let link = AddReferencesRequest {
        references_to_add: Some(vec![AddReferencesItem {
            source_node_id: added.clone(),
            reference_type_id: ReferenceTypeId::HasComponent.into(),
            is_forward: true,
            target_node_id: ExpandedNodeId::new(double.clone()),
            ..Default::default()
        }]),
        ..Default::default()
    };
    let delete = DeleteNodesRequest {
        nodes_to_delete: Some(vec![DeleteNodesItem {
            node_id: added,
            delete_target_references: true,
        }]),
        ..Default::default()
    };
    let file = NodeId::numeric(1, 100);
    let alarm = NodeId::numeric(1, 10);
    let comment = Variant::from(LocalizedText::text("ok"));
    let publish = || ServiceRequest::from(PublishRequest::default());
    vec![
        monitor(
            ObjectId::Server.into(),
            AttributeId::EventNotifier,
            ExtensionObject::from_message(&events),
        ),
        write(50.0),
        publish(),
        monitor(
            double.clone(),
            AttributeId::Value,
            ExtensionObject::from_message(&average),
        ),
        write(0.0),
        publish(),
        call(file.clone(), MethodId::FileType_Open, vec![Variant::Byte(3)]),
        call(
            file,
            MethodId::FileType_Read,
            vec![Variant::UInt32(1), Variant::Int32(10)],
        ),
        call(
            ObjectId::Aliases.into(),
            MethodId::AliasNameCategoryType_FindAlias,
            vec!["TT-1%".into(), NodeId::NULL.into()],
        ),
        add.into(),
        link.into(),
        delete.into(),
        call(
            alarm.clone(),
            MethodId::AcknowledgeableConditionType_Acknowledge,
            vec![ByteString::from(vec![1u8]).into(), comment],
        ),
        call(alarm, MethodId::AlarmConditionType_Suppress, vec![]),
        call(
            ObjectTypeId::ConditionType.into(),
            MethodId::ConditionType_ConditionRefresh,
            vec![Variant::UInt32(1)],
        ),
        call(
            ObjectId::Server_ServerCapabilities_RoleSet.into(),
            MethodId::Server_ServerCapabilities_RoleSet_AddRole,
            vec!["r".into(), "".into()],
        ),
    ]
}
