//! Packets recorded by node-opcua (`packages/node-opcua-transport/test-fixtures/
//! fixture_full_tcp_packets.ts`) decoded through the framing, the chunk layer and the
//! service decoders.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

use bytes::BytesMut;
use opcua_rs_crypto::{MessageSecurityMode, SecurityPolicy};
use opcua_rs_secure_channel::chunk::*;
use opcua_rs_transport::*;
use opcua_rs_types::{
    DecodingOptions, SecurityTokenRequestType, ServiceRequest, ServiceResponse, StatusCode, decode_from_slice,
};
use tokio_util::codec::Decoder as _;

/// Parse a node-opcua `makeBufferFromTrace` dump (32 bytes per line).
fn from_trace(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for line in s.lines() {
        let mut tokens = line.split_whitespace();
        if tokens.next().is_none() {
            continue;
        }
        out.extend(
            tokens
                .take(32)
                .take_while(|t| t.len() == 2 && t.bytes().all(|b| b.is_ascii_hexdigit()))
                .map(|t| u8::from_str_radix(t, 16).unwrap()),
        );
    }
    out
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

const HELLO: &str = r#"
00000000: 48 45 4c 46 4f 00 00 00 00 00 00 00 ff ff 00 00 ff ff 00 00 00 00 40 00 00 00 00 00 2f 00 00 00    HELFO.................@...../...
00000020: 6f 70 63 2e 74 63 70 3a 2f 2f 74 61 74 74 61 74 61 3a 36 32 35 34 33 2f 41 41 41 41 41 2f 41 67    opc.tcp://tattata:62543/AAAAA/Ag
00000040: 67 72 65 67 61 74 69 6f 6e 53 65 72 76 65 72                                                       gregationServer
"#;

/// endpointUrl length altered to 0xff2f
const ALTERED_HELLO_1: &str = r#"
00000000: 48 45 4c 46 4f 00 00 00 00 00 00 00 ff ff 00 00 ff ff 00 00 00 00 40 00 00 00 00 00 2f ff 00 00    HELFO.................@...../...
00000020: 6f 70 63 2e 74 63 70 3a 2f 2f 74 61 74 74 61 74 61 3a 36 32 35 34 33 2f 41 41 41 41 41 2f 41 67    opc.tcp://tattata:62543/AAAAA/Ag
00000040: 67 72 65 67 61 74 69 6f 6e 53 65 72 76 65 72                                                       gregationServer
"#;

const ALTERED_HELLO_2: &str = "48454c46390000000000000000000100000001000000000000000000595555556f70632e7463703a2f2f6c6f63616c686f73743a343834302f";
const ALTERED_HELLO_3: &str = "48454c46390000000000000000000100000001000000000000000000020000106f70632e7463703a2f2f6c6f63616c686f73743a343834302f";

const ACK: &str = r#"
00000000: 41 43 4b 46 1c 00 00 00 00 00 00 00 ff ff 00 00 ff ff 00 00 00 00 40 00 00 00 00 00                ACKF..................@.....
"#;

const OPEN_REQUEST: &str = r#"
00000000: 4f 50 4e 46 84 00 00 00 00 00 00 00 2f 00 00 00 68 74 74 70 3a 2f 2f 6f 70 63 66 6f 75 6e 64 61    OPNF......../...http://opcfounda
00000020: 74 69 6f 6e 2e 6f 72 67 2f 55 41 2f 53 65 63 75 72 69 74 79 50 6f 6c 69 63 79 23 4e 6f 6e 65 ff    tion.org/UA/SecurityPolicy#None.
00000040: ff ff ff ff ff ff ff 01 00 00 00 02 00 00 00 01 00 be 01 00 00 43 b2 42 d9 d0 1d cf 01 00 00 00    .................>...C2BYP.O....
00000060: 00 00 00 00 00 ff ff ff ff 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 01 00 00 00 00 00 00 00    ................................
00000080: 80 ee 36 00                                                                                        .n6.
"#;

/// message type altered to "PPN"
const ALTERED_OPEN_REQUEST_1: &str = r#"
00000000: 50 50 4e 46 84 00 00 00 00 00 00 00 2f 00 00 00 68 74 74 70 3a 2f 2f 6f 70 63 66 6f 75 6e 64 61    PPNF......../...http://opcfounda
00000020: 74 69 6f 6e 2e 6f 72 67 2f 55 41 2f 53 65 63 75 72 69 74 79 50 6f 6c 69 63 79 23 4e 6f 6e 65 ff    tion.org/UA/SecurityPolicy#None.
00000040: ff ff ff ff ff ff ff 01 00 00 00 02 00 00 00 01 00 be 01 00 00 43 b2 42 d9 d0 1d cf 01 00 00 00    .................>...C2BYP.O....
00000060: 00 00 00 00 00 ff ff ff ff 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 01 00 00 00 00 00 00 00    ................................
00000080: 80 ee 36 00                                                                                        .n6.
"#;

/// policy URI length altered to 0x00ffff2f
const ALTERED_OPEN_REQUEST_2: &str = r#"
00000000: 4f 50 4e 46 84 00 00 00 00 00 00 00 2f FF FF 00 68 74 74 70 3a 2f 2f 6f 70 63 66 6f 75 6e 64 61    PPNF......../...http://opcfounda
00000020: 74 69 6f 6e 2e 6f 72 67 2f 55 41 2f 53 65 63 75 72 69 74 79 50 6f 6c 69 63 79 23 4e 6f 6e 65 ff    tion.org/UA/SecurityPolicy#None.
00000040: ff ff ff ff ff ff ff 01 00 00 00 02 00 00 00 01 00 be 01 00 00 43 b2 42 d9 d0 1d cf 01 00 00 00    .................>...C2BYP.O....
00000060: 00 00 00 00 00 ff ff ff ff 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 01 00 00 00 00 00 00 00    ................................
00000080: 80 ee 36 00                                                                                        .n6.
"#;

const OPEN_RESPONSE: &str = r#"
00000000: 4f 50 4e 46 87 00 00 00 0a 00 00 00 2f 00 00 00 68 74 74 70 3a 2f 2f 6f 70 63 66 6f 75 6e 64 61    OPNF......../...http://opcfounda
00000020: 74 69 6f 6e 2e 6f 72 67 2f 55 41 2f 53 65 63 75 72 69 74 79 50 6f 6c 69 63 79 23 4e 6f 6e 65 ff    tion.org/UA/SecurityPolicy#None.
00000040: ff ff ff ff ff ff ff 01 00 00 00 01 00 00 00 01 00 c1 01 4b 87 44 d9 d0 1d cf 01 01 00 00 00 00    .................A.K.DYP.O......
00000060: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 0a 00 00 00 01 00 00 00 ed c3 43 d9 d0 1d cf 01 80    .......................mCCYP.O..
00000080: ee 36 00 00 00 00 00                                                                               n6.....
"#;

const GET_ENDPOINTS_REQUEST: &str = r#"
00000000: 4d 53 47 46 74 00 00 00 0a 00 00 00 01 00 00 00 02 00 00 00 01 00 00 00 01 00 ac 01 00 00 b7 19    MSGFt.....................,...7.
00000020: 40 d9 d0 1d cf 01 01 00 00 00 00 00 00 00 ff ff ff ff 00 00 00 00 00 00 00 2f 00 00 00 6f 70 63    @YP.O..................../...opc
00000040: 2e 74 63 70 3a 2f 2f 74 61 74 74 61 74 61 3a 36 32 35 34 33 2f 41 41 41 41 41 2f 41 67 67 72 65    .tcp://tattata:62543/AAAAA/Aggre
00000060: 67 61 74 69 6f 6e 53 65 72 76 65 72 00 00 00 00 00 00 00 00                                        gationServer........
"#;

/// endpointUrl length altered to 0xffffff2f (negative)
const ALTERED_GET_ENDPOINTS_REQUEST: &str = r#"
00000000: 4d 53 47 46 74 00 00 00 0a 00 00 00 01 00 00 00 02 00 00 00 01 00 00 00 01 00 ac 01 00 00 b7 19    MSGFt.....................,...7.
00000020: 40 d9 d0 1d cf 01 01 00 00 00 00 00 00 00 ff ff ff ff 00 00 00 00 00 00 00 2f FF FF FF 6f 70 63    @YP.O..................../...opc
00000040: 2e 74 63 70 3a 2f 2f 74 61 74 74 61 74 61 3a 36 32 35 34 33 2f 41 41 41 41 41 2f 41 67 67 72 65    .tcp://tattata:62543/AAAAA/Aggre
00000060: 67 61 74 69 6f 6e 53 65 72 76 65 72 00 00 00 00 00 00 00 00                                        gationServer........
"#;

const CLOSE_REQUEST: &str = r#"
00000000: 43 4c 4f 46 39 00 00 00 0a 00 00 00 01 00 00 00 03 00 00 00 03 00 00 00 01 00 c4 01 00 00 95 78    CLOF9.....................D....x
00000020: 65 d9 d0 1d cf 01 00 00 00 00 00 00 00 00 ff ff ff ff 00 00 00 00 00 00 00                         eYP.O....................
"#;

/// Frames a byte stream with the codec, feeding it in small pieces.
fn frame(bytes: &[u8], max: usize) -> Result<Vec<Chunk>, TransportError> {
    let mut codec = TcpCodec::new(max);
    let mut src = BytesMut::new();
    let mut out = Vec::new();
    for piece in bytes.chunks(7) {
        src.extend_from_slice(piece);
        while let Some(c) = codec.decode(&mut src)? {
            out.push(c);
        }
    }
    assert!(src.is_empty());
    Ok(out)
}

fn single(trace: &str) -> Chunk {
    let bytes = from_trace(trace);
    let mut chunks = frame(&bytes, 65536).unwrap();
    assert_eq!(chunks.len(), 1);
    let c = chunks.pop().unwrap();
    assert_eq!(c.data.len(), bytes.len());
    c
}

#[test]
fn hello_and_acknowledge() {
    let c = single(HELLO);
    assert_eq!(c.header.message_type, MessageType::Hello);
    let hello = HelloMessage::decode(c.body()).unwrap();
    assert_eq!(hello.protocol_version, 0);
    assert_eq!(hello.receive_buffer_size, 65535);
    assert_eq!(hello.send_buffer_size, 65535);
    assert_eq!(hello.max_message_size, 4 * 1024 * 1024);
    assert_eq!(hello.max_chunk_count, 0);
    assert_eq!(
        hello.endpoint_url,
        "opc.tcp://tattata:62543/AAAAA/AggregationServer"
    );
    // our encoder produces the same bytes
    assert_eq!(&hello.encode().unwrap()[..], &from_trace(HELLO)[..]);

    let (ack, limits) = negotiate_server(&TransportLimits::default(), &hello).unwrap();
    assert_eq!(limits.send_buffer_size, 65535);
    assert_eq!(limits.receive_buffer_size, 65535);
    assert_eq!(limits.send_max_message_size, 4 * 1024 * 1024);

    let c = single(ACK);
    assert_eq!(c.header.message_type, MessageType::Acknowledge);
    let recorded = AcknowledgeMessage::decode(c.body()).unwrap();
    assert_eq!(recorded.receive_buffer_size, 65535);
    assert_eq!(recorded.max_message_size, 4 * 1024 * 1024);
    assert_eq!(&recorded.encode()[..], &from_trace(ACK)[..]);
    assert_eq!(ack.protocol_version, recorded.protocol_version);
}

#[test]
fn altered_hello_messages_are_rejected() {
    let c = single(ALTERED_HELLO_1);
    assert_eq!(
        HelloMessage::decode(c.body()).unwrap_err().status_code(),
        StatusCode::BAD_TCP_ENDPOINT_URL_INVALID
    );
    for h in [ALTERED_HELLO_2, ALTERED_HELLO_3] {
        let bytes = hex(h);
        let c = frame(&bytes, 65536).unwrap().pop().unwrap();
        assert!(HelloMessage::decode(c.body()).is_err());
    }
}

#[test]
fn open_secure_channel_request_and_response() {
    let opts = DecodingOptions::default();
    let c = single(OPEN_REQUEST);
    assert_eq!(c.header.message_type, MessageType::OpenSecureChannel);
    assert_eq!(c.secure_channel_id(), Some(0));
    let (header, len) = AsymmetricSecurityHeader::decode(&c.data[SECURE_MESSAGE_HEADER_SIZE..]).unwrap();
    assert_eq!(header.security_policy_uri, SecurityPolicy::None.uri());
    assert!(header.sender_certificate.is_none());
    assert!(header.receiver_certificate_thumbprint.is_none());
    let opened = open_asymmetric(
        c.data,
        SECURE_MESSAGE_HEADER_SIZE + len,
        SecurityPolicy::None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(opened.sequence_number, 1);
    assert_eq!(opened.request_id, 2);
    let ServiceRequest::OpenSecureChannel(req) =
        decode_from_slice::<ServiceRequest>(&opened.body, &opts).unwrap()
    else {
        panic!("not an OpenSecureChannelRequest")
    };
    assert_eq!(req.request_type, SecurityTokenRequestType::Issue);
    assert_eq!(req.requested_lifetime, 3_600_000);

    let c = single(OPEN_RESPONSE);
    assert_eq!(c.secure_channel_id(), Some(10));
    let (_, len) = AsymmetricSecurityHeader::decode(&c.data[SECURE_MESSAGE_HEADER_SIZE..]).unwrap();
    let opened = open_asymmetric(
        c.data,
        SECURE_MESSAGE_HEADER_SIZE + len,
        SecurityPolicy::None,
        None,
        None,
    )
    .unwrap();
    assert_eq!((opened.sequence_number, opened.request_id), (1, 1));
    let ServiceResponse::OpenSecureChannel(resp) =
        decode_from_slice::<ServiceResponse>(&opened.body, &opts).unwrap()
    else {
        panic!("not an OpenSecureChannelResponse")
    };
    assert_eq!(resp.security_token.channel_id, 10);
    assert_eq!(resp.security_token.token_id, 1);
    assert_eq!(resp.security_token.revised_lifetime, 3_600_000);
}

#[test]
fn altered_open_requests_are_rejected() {
    let bytes = from_trace(ALTERED_OPEN_REQUEST_1);
    assert_eq!(
        frame(&bytes, 65536).unwrap_err().status_code(),
        StatusCode::BAD_TCP_MESSAGE_TYPE_INVALID
    );
    let c = single(ALTERED_OPEN_REQUEST_2);
    assert!(AsymmetricSecurityHeader::decode(&c.data[SECURE_MESSAGE_HEADER_SIZE..]).is_err());
}

#[test]
fn get_endpoints_and_close_through_symmetric_layer() {
    let opts = DecodingOptions::default();
    let keys = SecurityPolicy::None.derive_keys(&[], &[]);
    let c = single(GET_ENDPOINTS_REQUEST);
    assert_eq!(c.secure_channel_id(), Some(10));
    assert_eq!(symmetric_token_id(&c.data), Some(1));
    let opened = open_symmetric(c.data, SecurityPolicy::None, MessageSecurityMode::None, &keys).unwrap();
    assert_eq!((opened.sequence_number, opened.request_id), (2, 1));
    let ServiceRequest::GetEndpoints(req) = decode_from_slice::<ServiceRequest>(&opened.body, &opts).unwrap()
    else {
        panic!("not a GetEndpointsRequest")
    };
    assert_eq!(
        req.endpoint_url,
        "opc.tcp://tattata:62543/AAAAA/AggregationServer"
    );

    // re-encoding with our chunk layer gives back the recorded packet
    let mut buf = BytesMut::new();
    buf.extend_from_slice(&[0; SYMMETRIC_HEADROOM]);
    buf.extend_from_slice(&opened.body);
    let info = ChunkInfo {
        message_type: MessageType::Message,
        chunk_type: ChunkType::Final,
        channel_id: 10,
        token_id: 1,
        sequence_number: 2,
        request_id: 1,
    };
    seal_symmetric(
        &mut buf,
        &info,
        SecurityPolicy::None,
        MessageSecurityMode::None,
        &keys,
    )
    .unwrap();
    assert_eq!(&buf[..], &from_trace(GET_ENDPOINTS_REQUEST)[..]);

    let c = single(ALTERED_GET_ENDPOINTS_REQUEST);
    let opened = open_symmetric(c.data, SecurityPolicy::None, MessageSecurityMode::None, &keys).unwrap();
    assert!(decode_from_slice::<ServiceRequest>(&opened.body, &opts).is_err());

    let c = single(CLOSE_REQUEST);
    assert_eq!(c.header.message_type, MessageType::CloseSecureChannel);
    let opened = open_symmetric(c.data, SecurityPolicy::None, MessageSecurityMode::None, &keys).unwrap();
    assert_eq!((opened.sequence_number, opened.request_id), (3, 3));
    assert!(matches!(
        decode_from_slice::<ServiceRequest>(&opened.body, &opts).unwrap(),
        ServiceRequest::CloseSecureChannel(_)
    ));
}

#[test]
fn whole_conversation_as_one_stream() {
    let mut stream = Vec::new();
    for t in [HELLO, OPEN_REQUEST, GET_ENDPOINTS_REQUEST, CLOSE_REQUEST] {
        stream.extend(from_trace(t));
    }
    let types: Vec<MessageType> = frame(&stream, 65536)
        .unwrap()
        .iter()
        .map(|c| c.header.message_type)
        .collect();
    assert_eq!(
        types,
        [
            MessageType::Hello,
            MessageType::OpenSecureChannel,
            MessageType::Message,
            MessageType::CloseSecureChannel
        ]
    );
    // with a receive buffer smaller than the OPN chunk (132 bytes)
    assert_eq!(
        frame(&stream, 100).unwrap_err().status_code(),
        StatusCode::BAD_TCP_MESSAGE_TOO_LARGE
    );
}
