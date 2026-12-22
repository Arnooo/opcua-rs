//! Service messages: real packets captured by node-opcua decoded and re-encoded byte for
//! byte, and generated message round trips.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::packets::*;
use common::{from_trace, round_trip};
use opcua_rs_types::*;

/// Extract the service body of a chunk (after the message, security and sequence headers),
/// checking the message size in the header.
fn body(trace: &str, offset: usize) -> Vec<u8> {
    let packet = from_trace(trace);
    let size = u32::from_le_bytes(packet[4..8].try_into().unwrap()) as usize;
    assert_eq!(size, packet.len(), "trace parsing");
    packet[offset..].to_vec()
}

const SYM_BODY: usize = 24; // MSG/CLO: header 8 + channel id 4 + token id 4 + seq 4 + request id 4
const OPN_BODY: usize = 79; // OPN with policy None, null certificate and thumbprint

fn request_round_trip(bytes: &[u8]) -> ServiceRequest {
    let req: ServiceRequest = decode_from_slice(bytes, &DecodingOptions::default()).unwrap();
    let mut out = Vec::new();
    req.encode_with_type_id(&mut out).unwrap();
    assert_eq!(out, bytes, "re-encoding of {}", req.type_name());
    assert_eq!(req.byte_len_with_type_id(), bytes.len());
    req
}

fn response_round_trip(bytes: &[u8]) -> ServiceResponse {
    let resp: ServiceResponse = decode_from_slice(bytes, &DecodingOptions::default()).unwrap();
    let mut out = Vec::new();
    resp.encode_with_type_id(&mut out).unwrap();
    assert_eq!(out, bytes, "re-encoding of {}", resp.type_name());
    resp
}

#[test]
fn get_endpoints_request_from_node_opcua() {
    let bytes = body(GET_ENDPOINTS_REQUEST, SYM_BODY);
    // type id: four-byte NodeId i=428 (GetEndpointsRequest_Encoding_DefaultBinary)
    assert_eq!(&bytes[..4], &[0x01, 0x00, 0xAC, 0x01]);
    let req = request_round_trip(&bytes);
    assert_eq!(
        req.encoding_id(),
        ObjectId::GetEndpointsRequest_Encoding_DefaultBinary
    );
    assert_eq!(req.request_handle(), 1);
    let ServiceRequest::GetEndpoints(m) = req else {
        panic!("wrong type")
    };
    assert_eq!(m.endpoint_url, "opc.tcp://tattata:62543/AAAAA/AggregationServer");
    assert_eq!(m.locale_ids, Some(vec![]));
    assert_eq!(m.profile_uris, Some(vec![]));
    assert!(m.request_header.authentication_token.is_null());
    assert!(m.request_header.audit_entry_id.is_null());
    assert!(m.request_header.additional_header.is_null());
}

#[test]
fn open_secure_channel_from_node_opcua() {
    let req = request_round_trip(&body(OPEN_SECURE_CHANNEL_REQUEST, OPN_BODY));
    let ServiceRequest::OpenSecureChannel(m) = req else {
        panic!("wrong type")
    };
    assert_eq!(m.request_type, SecurityTokenRequestType::Issue);
    assert_eq!(m.security_mode, MessageSecurityMode::None);
    assert_eq!(m.requested_lifetime, 3_600_000);
    assert_eq!(m.client_nonce, ByteString::from(vec![]));

    let resp = response_round_trip(&body(OPEN_SECURE_CHANNEL_RESPONSE, OPN_BODY));
    assert_eq!(
        resp.encoding_id(),
        ObjectId::OpenSecureChannelResponse_Encoding_DefaultBinary
    );
    assert_eq!(resp.service_result(), StatusCode::GOOD);
    let ServiceResponse::OpenSecureChannel(m) = resp else {
        panic!("wrong type")
    };
    assert_eq!(m.security_token.revised_lifetime, 3_600_000);
}

#[test]
fn close_secure_channel_from_node_opcua() {
    let req = request_round_trip(&body(CLOSE_SECURE_CHANNEL_REQUEST, SYM_BODY));
    assert!(matches!(req, ServiceRequest::CloseSecureChannel(_)));
}

#[test]
fn create_session_from_node_opcua() {
    let req = request_round_trip(&body(CREATE_SESSION_REQUEST, SYM_BODY));
    let ServiceRequest::CreateSession(m) = req else {
        panic!("wrong type")
    };
    assert_eq!(m.session_name, "MySession 1");
    assert_eq!(
        m.client_description.application_uri,
        "urn:XXXXXI11022:UA Sample Client"
    );
    assert_eq!(m.client_description.application_type, ApplicationType::Client);
    assert_eq!(m.endpoint_url, "opc.tcp://localhost:61210/UA/SampleClient");
    assert_eq!(m.client_nonce.len(), 32);
    assert_eq!(m.client_certificate.len(), 777);
    assert_eq!(m.requested_session_timeout, 600_000.0);
}

#[test]
fn activate_session_from_node_opcua() {
    let req = request_round_trip(&body(ACTIVATE_SESSION_REQUEST, SYM_BODY));
    let ServiceRequest::ActivateSession(m) = req else {
        panic!("wrong type")
    };
    // an opaque (ByteString) authentication token of 32 bytes
    match &m.request_header.authentication_token.identifier {
        Identifier::ByteString(b) => assert_eq!(&b.as_bytes()[..4], &[0x48, 0x09, 0xEE, 0xE7]),
        other => panic!("unexpected token {other:?}"),
    }
    assert_eq!(m.locale_ids, Some(vec!["fr-FR".into()]));
    // the identity token extension object is decoded through the registry
    assert_eq!(
        m.user_identity_token.type_id,
        ObjectId::AnonymousIdentityToken_Encoding_DefaultBinary
    );
    let token = m
        .user_identity_token
        .inner_as::<AnonymousIdentityToken>()
        .unwrap();
    assert_eq!(token.policy_id, "0");

    let resp = response_round_trip(&body(ACTIVATE_SESSION_RESPONSE, SYM_BODY));
    let ServiceResponse::ActivateSession(m) = resp else {
        panic!("wrong type")
    };
    assert_eq!(m.server_nonce.len(), 32);
    assert_eq!(m.results, Some(vec![]));
}

#[test]
fn read_request_with_type_id() {
    let request = ReadRequest {
        request_header: RequestHeader {
            request_handle: 42,
            timestamp: DateTime::from_ticks(130_331_484_000_000_000),
            ..Default::default()
        },
        max_age: 0.0,
        timestamps_to_return: TimestampsToReturn::Both,
        nodes_to_read: Some(vec![ReadValueId::value_of(VariableId::Server_ServerStatus)]),
    };
    let msg = ServiceRequest::from(request.clone());
    let mut bytes = Vec::new();
    msg.encode_with_type_id(&mut bytes).unwrap();
    let expected = common::hex(
        "01 00 77 02
         0000 0098de4ecb07cf01 2a000000 00000000 ffffffff 00000000 000000
         0000000000000000 02000000
         01000000 01 00 d008 0d000000 ffffffff 0000 ffffffff",
    );
    assert_eq!(bytes, expected);
    assert_eq!(request_round_trip(&bytes), msg);
    // the body alone is the generated struct
    round_trip(&request);
}

#[test]
fn read_response_and_service_fault() {
    let header = RequestHeader::new(NodeId::numeric(1, 7), 9, 1000);
    let response = ReadResponse {
        response_header: ResponseHeader::new(&header, StatusCode::GOOD),
        results: Some(vec![
            DataValue::new(Variant::Double(1.5)),
            DataValue::from_status(StatusCode::BAD_NODE_ID_UNKNOWN),
        ]),
        diagnostic_infos: None,
    };
    let msg = ServiceResponse::from(response);
    let mut bytes = Vec::new();
    msg.encode_with_type_id(&mut bytes).unwrap();
    let back = response_round_trip(&bytes);
    assert_eq!(back, msg);
    assert_eq!(back.request_handle(), 9);

    let fault = ServiceResponse::fault(&header, StatusCode::BAD_SESSION_ID_INVALID);
    let mut bytes = Vec::new();
    fault.encode_with_type_id(&mut bytes).unwrap();
    assert_eq!(&bytes[..4], &[0x01, 0x00, 0x8D, 0x01]); // i=397 ServiceFault_Encoding_DefaultBinary
    let back = response_round_trip(&bytes);
    assert!(back.is_service_fault());
    assert_eq!(back.service_result(), StatusCode::BAD_SESSION_ID_INVALID);
}

#[test]
fn unknown_or_wrong_direction_type_ids() {
    let opts = DecodingOptions::default();
    // a response id is not a request
    let mut bytes = Vec::new();
    ServiceResponse::fault(&RequestHeader::default(), StatusCode::BAD_TIMEOUT)
        .encode(&mut bytes)
        .unwrap();
    let err = decode_from_slice::<ServiceRequest>(&bytes, &opts).unwrap_err();
    assert!(matches!(err, EncodingError::UnsupportedService(_)));
    assert_eq!(err.status_code(), StatusCode::BAD_SERVICE_UNSUPPORTED);
    // ReadValueId is a structure, not a service
    let err = decode_from_slice::<ServiceRequest>(&[0x01, 0x00, 0x74, 0x02], &opts).unwrap_err();
    assert_eq!(err.status_code(), StatusCode::BAD_SERVICE_UNSUPPORTED);
    // a non-namespace-0 id
    let err = decode_from_slice::<ServiceResponse>(&[0x01, 0x02, 0x77, 0x02], &opts).unwrap_err();
    assert_eq!(err.status_code(), StatusCode::BAD_SERVICE_UNSUPPORTED);
}

#[test]
fn every_service_round_trips_by_default() {
    // build each request / response variant from its Default and round trip it
    let samples: Vec<ServiceRequest> = vec![
        ReadRequest::default().into(),
        WriteRequest::default().into(),
        BrowseRequest::default().into(),
        BrowseNextRequest::default().into(),
        TranslateBrowsePathsToNodeIdsRequest::default().into(),
        CallRequest::default().into(),
        CreateSubscriptionRequest::default().into(),
        CreateMonitoredItemsRequest::default().into(),
        PublishRequest::default().into(),
        RepublishRequest::default().into(),
        FindServersRequest::default().into(),
        CreateSessionRequest::default().into(),
        CloseSessionRequest::default().into(),
    ];
    for s in samples {
        let mut bytes = Vec::new();
        s.encode_with_type_id(&mut bytes).unwrap();
        assert_eq!(request_round_trip(&bytes), s);
    }
    let responses: Vec<ServiceResponse> = vec![
        ReadResponse::default().into(),
        PublishResponse::default().into(),
        GetEndpointsResponse::default().into(),
        CreateSessionResponse::default().into(),
    ];
    for s in responses {
        let mut bytes = Vec::new();
        s.encode_with_type_id(&mut bytes).unwrap();
        assert_eq!(response_round_trip(&bytes), s);
    }
}

#[test]
fn extension_objects() {
    let rv = ReadValueId::new(NodeId::numeric(2, 5), AttributeId::DisplayName);
    let eo = ExtensionObject::from_message(&rv);
    let bytes = round_trip(&eo);
    // type id i=628 (ReadValueId_Encoding_DefaultBinary), binary body, length
    assert_eq!(&bytes[..4], &[0x01, 0x00, 0x74, 0x02,][..4]);
    assert_eq!(bytes[4], 0x01);
    assert_eq!(
        u32::from_le_bytes(bytes[5..9].try_into().unwrap()) as usize,
        rv.byte_len()
    );
    assert_eq!(eo.inner_as::<ReadValueId>(), Some(&rv));
    assert_eq!(
        eo.decode_inner::<ReadValueId>(&DecodingOptions::default())
            .unwrap(),
        rv
    );
    assert!(
        eo.decode_inner::<ReadRequest>(&DecodingOptions::default())
            .is_err()
    );
    assert_eq!(eo.clone().into_inner::<ReadValueId>().unwrap(), rv);
    assert!(eo.clone().into_inner::<ReadRequest>().is_err());

    // unknown type ids keep the body undecoded; it can still be decoded on demand
    let raw = ExtensionObject::from_binary(NodeId::numeric(3, 1), vec![1, 2, 3]);
    let back: ExtensionObject = common::decode(&common::hex("01 03 01 00 01 03000000 010203")).unwrap();
    assert_eq!(back, raw);
    assert_eq!(
        back.body,
        ExtensionObjectBody::Binary(ByteString::from(vec![1, 2, 3]))
    );

    // a known type id with a binary body that was not decoded (built by hand)
    let manual = ExtensionObject::from_binary(
        <ReadValueId as UaStructure>::binary_encoding_id(),
        encode_to_vec(&rv).unwrap(),
    );
    assert_eq!(
        manual
            .decode_inner::<ReadValueId>(&DecodingOptions::default())
            .unwrap(),
        rv
    );
    assert_eq!(
        common::decode::<ExtensionObject>(&encode_to_vec(&manual).unwrap()).unwrap(),
        eo
    );

    // null and XML bodies
    common::check(&ExtensionObject::null(), &[0x00, 0x00, 0x00]);
    let xml = ExtensionObject {
        type_id: NodeId::numeric(0, 1),
        body: ExtensionObjectBody::Xml(XmlElement::new("<x/>")),
    };
    common::check(&xml, &common::hex("00 01 02 04000000 3c782f3e"));
    // a variant carrying a structure
    let v = Variant::from_structure(rv.clone());
    round_trip(&v);
}

#[test]
fn message_helpers() {
    let h = RequestHeader::new(NodeId::numeric(0, 0), 5, 2000);
    assert_eq!(h.request_handle, 5);
    assert_eq!(h.timeout_hint, 2000);
    assert!(!h.timestamp.is_null());
    let r = ResponseHeader::new(&h, StatusCode::BAD_TIMEOUT);
    assert_eq!(r.request_handle, 5);
    assert_eq!(AttributeId::try_from(13).unwrap(), AttributeId::Value);
    assert!(AttributeId::try_from(99).is_err());
    assert_eq!(AttributeId::Value.name(), "Value");
    assert_eq!(
        AttributeId::from_name("BrowseName"),
        Some(AttributeId::BrowseName)
    );
    let mode = MessageSecurityMode::try_from(3).unwrap();
    assert_eq!(mode, MessageSecurityMode::SignAndEncrypt);
    assert_eq!(mode.name(), "SignAndEncrypt");
    let access = AccessLevelType::CURRENT_READ | AccessLevelType::CURRENT_WRITE;
    assert_eq!(access.bits(), 3);
    assert!(access.contains(AccessLevelType::CURRENT_READ));
}
