//! End-to-end tests: server `accept` + client `connect` over localhost TCP.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use futures::StreamExt;
use opcua_rs_secure_channel::*;
use opcua_rs_transport::{ChunkType, ErrorMessage, HelloMessage, MessageHeader, MessageType, TcpCodec};
use opcua_rs_types::{
    ByteString, DataValue, NodeId, OpenSecureChannelRequest, RequestHeader, SecurityTokenRequestType,
    ServiceRequest, Variant, WriteRequest, WriteValue,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::codec::FramedRead;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn none_1000_concurrent_requests() {
    let server = start_server(server_config(None)).await;
    let config = client_config(
        server.addr,
        SecurityPolicy::None,
        MessageSecurityMode::None,
        None,
        None,
    );
    let channel = ClientChannel::connect(config).await.unwrap();
    let info = channel.info();
    assert_eq!(info.policy, SecurityPolicy::None);
    assert!(info.channel_id != 0);
    assert!(info.remote_certificate.is_none());
    exchange_concurrently(&channel, 1000).await;
    // GetEndpoints and a service fault
    let resp = channel
        .send(
            opcua_rs_types::GetEndpointsRequest {
                request_header: RequestHeader::new(NodeId::NULL, 5000, 1000),
                endpoint_url: "opc.tcp://localhost".into(),
                ..Default::default()
            }
            .into(),
        )
        .await
        .unwrap();
    assert!(matches!(resp, ServiceResponse::GetEndpoints(_)));
    let browse: ServiceRequest = opcua_rs_types::BrowseRequest {
        request_header: RequestHeader::new(NodeId::NULL, 5001, 1000),
        ..Default::default()
    }
    .into();
    let resp = channel.send(browse.clone()).await.unwrap();
    assert!(resp.is_service_fault());
    let err = channel.send_checked(browse).await.unwrap_err();
    assert_eq!(err.status_code(), StatusCode::BAD_SERVICE_UNSUPPORTED);
    channel.close().await;
    assert!(!channel.is_connected());
    assert!(matches!(
        channel.send(read_request(1, 1)).await,
        Err(ChannelError::Closed)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secure_policies_1000_concurrent_requests() {
    let (server_pki, client_pki) = trusted_pair(2048, 2048);
    let server = start_server(server_config(Some(&server_pki))).await;
    for (policy, mode) in SECURE {
        let config = client_config(server.addr, policy, mode, Some(&client_pki), Some(&server_pki));
        let channel = ClientChannel::connect(config)
            .await
            .unwrap_or_else(|e| panic!("{policy} {mode:?}: {e}"));
        let info = channel.info();
        assert_eq!((info.policy, info.mode), (policy, mode));
        assert_eq!(info.remote_certificate.as_ref(), Some(&*server_pki.cert));
        exchange_concurrently(&channel, 1000).await;
        channel.close().await;
    }
    assert!(server.accept_errors.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_keys_with_extra_padding() {
    // 4096-bit client key and 3072-bit server key: ExtraPaddingSize byte in both directions
    let (server_pki, client_pki) = trusted_pair(3072, 4096);
    let server = start_server(server_config(Some(&server_pki))).await;
    for (policy, mode) in [
        (
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
        ),
        (SecurityPolicy::Aes256Sha256RsaPss, MessageSecurityMode::Sign),
    ] {
        let config = client_config(server.addr, policy, mode, Some(&client_pki), Some(&server_pki));
        let channel = ClientChannel::connect(config).await.unwrap();
        exchange_concurrently(&channel, 50).await;
        channel.close().await;
    }
}

fn write_request(handle: u32, payload: Vec<u8>) -> ServiceRequest {
    WriteRequest {
        request_header: RequestHeader::new(NodeId::NULL, handle, 20_000),
        nodes_to_write: Some(vec![WriteValue {
            node_id: NodeId::numeric(1, 1),
            attribute_id: 13,
            value: DataValue::new(Variant::from(ByteString::from(payload))),
            ..Default::default()
        }]),
    }
    .into()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_messages_over_many_chunks() {
    let (server_pki, client_pki) = trusted_pair(2048, 2048);
    let mut config = server_config(Some(&server_pki));
    // small chunks: 8 KiB
    config.limits.receive_buffer_size = 8192;
    config.limits.send_buffer_size = 8192;
    let server = start_server(config).await;
    for (policy, mode) in [
        (SecurityPolicy::None, MessageSecurityMode::None),
        (
            SecurityPolicy::Aes128Sha256RsaOaep,
            MessageSecurityMode::SignAndEncrypt,
        ),
        (SecurityPolicy::Aes256Sha256RsaPss, MessageSecurityMode::Sign),
    ] {
        let config = client_config(server.addr, policy, mode, Some(&client_pki), Some(&server_pki));
        let channel = ClientChannel::connect(config).await.unwrap();
        assert_eq!(channel.info().negotiated_limits.send_buffer_size, 8192);
        let mut tasks = Vec::new();
        for (handle, size) in [
            (1u32, 3 * 1024 * 1024usize),
            (2, 8192 * 5 + 17),
            (3, 100),
            (4, 1_000_000),
        ] {
            let channel = channel.clone();
            tasks.push(tokio::spawn(async move {
                let payload: Vec<u8> = (0..size).map(|i| (i * 7 + handle as usize) as u8).collect();
                let resp = channel
                    .send(write_request(handle, payload.clone()))
                    .await
                    .unwrap();
                let ServiceResponse::Read(r) = resp else {
                    panic!("unexpected")
                };
                let results = r.results.unwrap();
                let Some(Variant::ByteString(b)) = &results[0].value else {
                    panic!("no value")
                };
                assert_eq!(b.as_bytes(), &payload[..], "payload {size}");
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        channel.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn token_renewal_while_traffic_flows() {
    let (server_pki, client_pki) = trusted_pair(2048, 2048);
    let mut config = server_config(Some(&server_pki));
    config.min_token_lifetime = Duration::from_millis(1000);
    config.max_token_lifetime = Duration::from_millis(2000);
    let server = start_server(config).await;
    for (policy, mode) in [
        (SecurityPolicy::None, MessageSecurityMode::None),
        (
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
        ),
        (SecurityPolicy::Aes256Sha256RsaPss, MessageSecurityMode::Sign),
    ] {
        let mut cc = client_config(server.addr, policy, mode, Some(&client_pki), Some(&server_pki));
        cc.requested_lifetime = Duration::from_secs(3600); // revised to 2 s by the server
        let channel = ClientChannel::connect(cc).await.unwrap();
        let start = tokio::time::Instant::now();
        let mut handle = 0u32;
        // 3 token lifetimes: without renewal the server closes the channel after 2 s
        while start.elapsed() < Duration::from_millis(6500) {
            let mut tasks = Vec::new();
            for _ in 0..20 {
                handle += 1;
                let channel = channel.clone();
                let h = handle;
                tasks.push(tokio::spawn(
                    async move { channel.send(read_request(h, 2)).await },
                ));
            }
            for t in tasks {
                let r = t
                    .await
                    .unwrap()
                    .unwrap_or_else(|e| panic!("{policy} {mode:?}: {e}"));
                assert!(matches!(r, ServiceResponse::Read(_)));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(channel.is_connected());
        channel.close().await;
    }
    assert!(server.channel_errors.lock().unwrap().is_empty());
}

#[tokio::test]
async fn untrusted_client_certificate_rejected() {
    let server_pki = pki("server", 2048);
    let client_pki = pki("client", 2048);
    client_pki.manager.trust(&server_pki.cert).unwrap();
    let server = start_server(server_config(Some(&server_pki))).await;
    let config = client_config(
        server.addr,
        SecurityPolicy::Basic256Sha256,
        MessageSecurityMode::SignAndEncrypt,
        Some(&client_pki),
        Some(&server_pki),
    );
    let err = ClientChannel::connect(config).await.unwrap_err();
    assert_eq!(err.status_code(), StatusCode::BAD_CERTIFICATE_UNTRUSTED, "{err}");
    // the certificate landed in the rejected folder of the server
    let rejected = server_pki.manager.rejected_certificates().unwrap();
    assert!(rejected.iter().any(|c| c == &*client_pki.cert));
}

#[tokio::test]
async fn untrusted_server_certificate_rejected_by_client() {
    let server_pki = pki("server", 2048);
    let client_pki = pki("client", 2048);
    server_pki.manager.trust(&client_pki.cert).unwrap();
    let server = start_server(server_config(Some(&server_pki))).await;
    let config = client_config(
        server.addr,
        SecurityPolicy::Basic256Sha256,
        MessageSecurityMode::Sign,
        Some(&client_pki),
        Some(&server_pki),
    );
    let err = ClientChannel::connect(config).await.unwrap_err();
    assert_eq!(err.status_code(), StatusCode::BAD_CERTIFICATE_UNTRUSTED);
}

#[tokio::test]
async fn server_certificate_must_match_expected_one() {
    let (server_pki, client_pki) = trusted_pair(2048, 2048);
    let other = pki("other-server", 2048);
    client_pki.manager.trust(&other.cert).unwrap();
    let server = start_server(server_config(Some(&server_pki))).await;
    // the client expects `other`: the server cannot decrypt (thumbprint mismatch)
    let config = client_config(
        server.addr,
        SecurityPolicy::Basic256Sha256,
        MessageSecurityMode::SignAndEncrypt,
        Some(&client_pki),
        Some(&other),
    );
    let err = ClientChannel::connect(config).await.unwrap_err();
    assert_eq!(err.status_code(), StatusCode::BAD_SECURITY_CHECKS_FAILED, "{err}");
}

#[tokio::test]
async fn wrong_policy_or_mode_rejected() {
    let (server_pki, client_pki) = trusted_pair(2048, 2048);
    let mut config = server_config(Some(&server_pki));
    config.allowed = vec![(
        SecurityPolicy::Basic256Sha256,
        MessageSecurityMode::SignAndEncrypt,
    )];
    let server = start_server(config).await;
    let cases = [
        (
            SecurityPolicy::None,
            MessageSecurityMode::None,
            StatusCode::BAD_SECURITY_POLICY_REJECTED,
        ),
        (
            SecurityPolicy::Aes256Sha256RsaPss,
            MessageSecurityMode::SignAndEncrypt,
            StatusCode::BAD_SECURITY_POLICY_REJECTED,
        ),
        (
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::Sign,
            StatusCode::BAD_SECURITY_MODE_REJECTED,
        ),
    ];
    for (policy, mode, expected) in cases {
        let cc = client_config(server.addr, policy, mode, Some(&client_pki), Some(&server_pki));
        let err = ClientChannel::connect(cc).await.unwrap_err();
        assert_eq!(err.status_code(), expected, "{policy} {mode:?}: {err}");
    }
    let cc = client_config(
        server.addr,
        SecurityPolicy::Basic256Sha256,
        MessageSecurityMode::SignAndEncrypt,
        Some(&client_pki),
        Some(&server_pki),
    );
    ClientChannel::connect(cc).await.unwrap().close().await;
}

/// Proxy flipping one byte of the first `MSG` chunk sent by the client.
async fn tampering_proxy(target: std::net::SocketAddr) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (client, _) = listener.accept().await.unwrap();
        let server = TcpStream::connect(target).await.unwrap();
        let (cr, mut cw) = client.into_split();
        let (mut sr, mut sw) = server.into_split();
        tokio::spawn(async move {
            let _ = tokio::io::copy(&mut sr, &mut cw).await;
            let _ = cw.shutdown().await;
        });
        let mut frames = FramedRead::new(cr, TcpCodec::new(1 << 24));
        let mut tampered = false;
        while let Some(Ok(mut chunk)) = frames.next().await {
            if chunk.header.message_type == MessageType::Message && !tampered {
                let n = chunk.data.len();
                chunk.data[n - 20] ^= 0x40;
                tampered = true;
            }
            if sw.write_all(&chunk.data).await.is_err() {
                break;
            }
        }
    });
    addr
}

#[tokio::test]
async fn tampered_chunk_closes_channel() {
    let (server_pki, client_pki) = trusted_pair(2048, 2048);
    let server = start_server(server_config(Some(&server_pki))).await;
    for (policy, mode) in [
        (
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
        ),
        (SecurityPolicy::Aes128Sha256RsaOaep, MessageSecurityMode::Sign),
    ] {
        let proxy = tampering_proxy(server.addr).await;
        let config = client_config(proxy, policy, mode, Some(&client_pki), Some(&server_pki));
        let channel = ClientChannel::connect(config).await.unwrap();
        let err = channel.send(read_request(1, 1)).await.unwrap_err();
        assert_eq!(err.status_code(), StatusCode::BAD_SECURITY_CHECKS_FAILED, "{err}");
        assert!(!channel.is_connected());
        assert_eq!(
            channel.close_reason().map(|(c, _)| c),
            Some(StatusCode::BAD_SECURITY_CHECKS_FAILED)
        );
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    let errors = server.channel_errors.lock().unwrap().clone();
    assert_eq!(errors, vec![StatusCode::BAD_SECURITY_CHECKS_FAILED; 2]);
}

async fn raw_hello(stream: &mut TcpStream) {
    let hello = HelloMessage {
        protocol_version: 0,
        receive_buffer_size: 65536,
        send_buffer_size: 65536,
        max_message_size: 0,
        max_chunk_count: 0,
        endpoint_url: "opc.tcp://localhost".into(),
    };
    stream.write_all(&hello.encode().unwrap()).await.unwrap();
    let mut ack = [0u8; 28];
    stream.read_exact(&mut ack).await.unwrap();
    assert_eq!(&ack[..4], b"ACKF");
}

async fn read_err(stream: &mut TcpStream) -> ErrorMessage {
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..4], b"ERRF", "{buf:?}");
    ErrorMessage::decode(&buf[8..]).unwrap()
}

#[tokio::test]
async fn oversized_chunk_gets_err_too_large() {
    let server = start_server(server_config(None)).await;
    let mut stream = TcpStream::connect(server.addr).await.unwrap();
    raw_hello(&mut stream).await;
    let header = MessageHeader::new(MessageType::OpenSecureChannel, ChunkType::Final, 1 << 20);
    stream.write_all(&header.encode()).await.unwrap();
    stream.write_all(&[0u8; 100]).await.unwrap();
    let err = read_err(&mut stream).await;
    assert_eq!(err.error, StatusCode::BAD_TCP_MESSAGE_TOO_LARGE);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        server.accept_errors.lock().unwrap().clone(),
        vec![StatusCode::BAD_TCP_MESSAGE_TOO_LARGE]
    );
}

#[tokio::test]
async fn oversized_chunk_on_open_channel() {
    let server = start_server(server_config(None)).await;
    // a client announcing a larger send buffer than the server receive buffer would be
    // clamped; forge an oversized chunk on an established channel through a raw connection
    let config = client_config(
        server.addr,
        SecurityPolicy::None,
        MessageSecurityMode::None,
        None,
        None,
    );
    let channel = ClientChannel::connect(config).await.unwrap();
    exchange_concurrently(&channel, 5).await;
    channel.close().await;
    let mut stream = TcpStream::connect(server.addr).await.unwrap();
    raw_hello(&mut stream).await;
    stream.write_all(b"MSGF\xff\xff\xff\x7f").await.unwrap();
    let err = read_err(&mut stream).await;
    assert_eq!(err.error, StatusCode::BAD_TCP_MESSAGE_TOO_LARGE);
}

#[tokio::test]
async fn request_larger_than_server_limit_rejected_locally() {
    let mut config = server_config(None);
    config.limits.max_message_size = 100_000;
    let server = start_server(config).await;
    let cc = client_config(
        server.addr,
        SecurityPolicy::None,
        MessageSecurityMode::None,
        None,
        None,
    );
    let channel = ClientChannel::connect(cc).await.unwrap();
    assert_eq!(channel.info().negotiated_limits.send_max_message_size, 100_000);
    let err = channel
        .send(write_request(1, vec![0; 200_000]))
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), StatusCode::BAD_REQUEST_TOO_LARGE);
    // the channel is still usable
    channel.send(write_request(2, vec![0; 50_000])).await.unwrap();
}

#[tokio::test]
async fn response_too_large_becomes_service_fault() {
    let server = start_server(server_config(None)).await;
    let mut cc = client_config(
        server.addr,
        SecurityPolicy::None,
        MessageSecurityMode::None,
        None,
        None,
    );
    cc.limits.max_message_size = 100_000;
    let channel = ClientChannel::connect(cc).await.unwrap();
    // the request fits the server limit; the echoed response exceeds the client limit
    let resp = channel.send(write_request(7, vec![1; 150_000])).await.unwrap();
    assert!(resp.is_service_fault());
    assert_eq!(resp.service_result(), StatusCode::BAD_RESPONSE_TOO_LARGE);
    assert_eq!(resp.request_handle(), 7);
}

#[tokio::test]
async fn undecodable_request_gets_service_fault() {
    let mut config = server_config(None);
    config.decoding.max_array_length = 10;
    let server = start_server(config).await;
    let cc = client_config(
        server.addr,
        SecurityPolicy::None,
        MessageSecurityMode::None,
        None,
        None,
    );
    let channel = ClientChannel::connect(cc).await.unwrap();
    let resp = channel.send(read_request(3, 20)).await.unwrap();
    assert_eq!(resp.service_result(), StatusCode::BAD_ENCODING_LIMITS_EXCEEDED);
    assert_eq!(resp.request_handle(), 3);
    let resp = channel.send(read_request(4, 5)).await.unwrap();
    assert!(!resp.is_service_fault());
}

#[tokio::test]
async fn slowloris_hello_timeout() {
    let mut config = server_config(None);
    config.hello_timeout = Duration::from_millis(300);
    let server = start_server(config).await;
    // nothing but half a header
    let mut stream = TcpStream::connect(server.addr).await.unwrap();
    stream.write_all(b"HEL").await.unwrap();
    let err = read_err(&mut stream).await;
    assert_eq!(err.error, StatusCode::BAD_TIMEOUT);
    // Hello but no OpenSecureChannel
    let mut stream = TcpStream::connect(server.addr).await.unwrap();
    raw_hello(&mut stream).await;
    let err = read_err(&mut stream).await;
    assert_eq!(err.error, StatusCode::BAD_TIMEOUT);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        server.accept_errors.lock().unwrap().clone(),
        vec![StatusCode::BAD_TIMEOUT, StatusCode::BAD_TIMEOUT]
    );
}

#[tokio::test]
async fn garbage_instead_of_hello() {
    let server = start_server(server_config(None)).await;
    let mut stream = TcpStream::connect(server.addr).await.unwrap();
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let err = read_err(&mut stream).await;
    assert_eq!(err.error, StatusCode::BAD_TCP_MESSAGE_TYPE_INVALID);
}

#[tokio::test]
async fn client_close_ends_server_receiver() {
    let config = Arc::new(server_config(None));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let channel = accept(stream, config).await.unwrap();
        assert_eq!(
            channel.info().endpoint_url,
            format!("opc.tcp://localhost:{}/test", addr.port())
        );
        assert!(channel.info().remote_addr.is_some());
        let (mut rx, tx) = channel.split();
        let req = rx.recv().await.unwrap().unwrap();
        tx.send(req.request_id, respond(&req.request)).await.unwrap();
        // CloseSecureChannel -> None
        assert!(rx.recv().await.is_none());
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(tx.is_closed());
        assert!(matches!(
            tx.send(1, respond(&read_request(1, 1))).await,
            Err(ChannelError::Closed)
        ));
    });
    let cc = client_config(addr, SecurityPolicy::None, MessageSecurityMode::None, None, None);
    let channel = ClientChannel::connect(cc).await.unwrap();
    channel.send(read_request(1, 1)).await.unwrap();
    channel.close().await;
    server.await.unwrap();
}

#[tokio::test]
async fn server_close_with_status_reaches_client() {
    let config = Arc::new(server_config(None));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let channel = accept(stream, config).await.unwrap();
        let (mut rx, tx) = channel.split();
        let _req = rx.recv().await.unwrap().unwrap();
        tx.close(StatusCode::BAD_SERVER_HALTED).await;
    });
    let cc = client_config(addr, SecurityPolicy::None, MessageSecurityMode::None, None, None);
    let channel = ClientChannel::connect(cc).await.unwrap();
    let err = channel.send(read_request(1, 1)).await.unwrap_err();
    assert_eq!(err.status_code(), StatusCode::BAD_SERVER_HALTED);
    assert!(!channel.is_connected());
}

#[tokio::test]
async fn request_timeout_and_back_pressure() {
    let mut config = server_config(None);
    config.max_pending_requests = 2;
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let channel = accept(stream, config).await.unwrap();
        let (mut rx, tx) = channel.split();
        // do not consume until told to
        go_rx.await.unwrap();
        while let Some(Ok(req)) = rx.recv().await {
            tx.send(req.request_id, respond(&req.request)).await.unwrap();
        }
    });
    let mut cc = client_config(addr, SecurityPolicy::None, MessageSecurityMode::None, None, None);
    cc.request_timeout = Duration::from_millis(200);
    let channel = ClientChannel::connect(cc).await.unwrap();
    // timeoutHint 0 -> request_timeout
    let mut r = read_request(1, 1);
    r.request_header_mut().timeout_hint = 0;
    assert!(matches!(channel.send(r).await, Err(ChannelError::Timeout)));
    // many requests queued while the server does not consume them
    let mut tasks = Vec::new();
    for h in 2..50u32 {
        let channel = channel.clone();
        tasks.push(tokio::spawn(
            async move { channel.send(read_request(h, 1)).await },
        ));
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    go_tx.send(()).unwrap();
    for t in tasks {
        let resp = t.await.unwrap().unwrap();
        assert!(matches!(resp, ServiceResponse::Read(_)));
    }
    assert!(channel.is_connected());
}

#[tokio::test]
async fn connect_errors() {
    // nothing listening. The port stays bound, without listening, during the test: closed, the
    // system could give it to a server of another test running at the same time
    let reserved = tokio::net::TcpSocket::new_v4().unwrap();
    reserved.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = reserved.local_addr().unwrap();
    let cc = client_config(addr, SecurityPolicy::None, MessageSecurityMode::None, None, None);
    assert!(matches!(
        ClientChannel::connect(cc).await,
        Err(ChannelError::Io(_))
    ));
    // invalid URL
    let mut cc = client_config(addr, SecurityPolicy::None, MessageSecurityMode::None, None, None);
    cc.endpoint_url = "http://localhost".into();
    assert_eq!(
        ClientChannel::connect(cc).await.unwrap_err().status_code(),
        StatusCode::BAD_TCP_ENDPOINT_URL_INVALID
    );
    // server that never answers
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (_s, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(10)).await;
    });
    let mut cc = client_config(addr, SecurityPolicy::None, MessageSecurityMode::None, None, None);
    cc.connect_timeout = Duration::from_millis(200);
    assert!(matches!(
        ClientChannel::connect(cc).await,
        Err(ChannelError::Timeout)
    ));
    // secure policy without certificates
    let cc = ClientChannelConfig::new(
        format!("opc.tcp://127.0.0.1:{}", addr.port()),
        ChannelSecurity {
            policy: SecurityPolicy::Basic256Sha256,
            mode: MessageSecurityMode::Sign,
            certificate: None,
            private_key: None,
        },
    );
    assert_eq!(
        ClientChannel::connect(cc).await.unwrap_err().status_code(),
        StatusCode::BAD_CONFIGURATION_ERROR
    );
}

#[tokio::test]
async fn dropping_the_client_closes_the_connection() {
    let config = Arc::new(server_config(None));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let channel = accept(stream, config).await.unwrap();
        let (mut rx, _tx) = channel.split();
        tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
    });
    let cc = client_config(addr, SecurityPolicy::None, MessageSecurityMode::None, None, None);
    let channel = ClientChannel::connect(cc).await.unwrap();
    let clone = channel.clone();
    drop(channel);
    drop(clone);
    assert!(server.await.unwrap().is_none());
}

#[tokio::test]
async fn dropping_the_server_channel_closes_the_connection() {
    let config = Arc::new(server_config(None));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let channel = accept(stream, config).await.unwrap();
        drop(channel);
    });
    let cc = client_config(addr, SecurityPolicy::None, MessageSecurityMode::None, None, None);
    let channel = ClientChannel::connect(cc).await.unwrap();
    let err = channel.send(read_request(1, 1)).await.unwrap_err();
    assert!(
        matches!(err, ChannelError::Closed | ChannelError::Status(..)),
        "{err}"
    );
    assert!(!channel.is_connected());
}

/// A client that stops reading fills the queue of the writer: closing its channel must not wait
/// for it (certificates removed from the trust list, server shutdown).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_that_does_not_read_is_closed() {
    let (client_end, client_pump) = tokio::io::duplex(64 * 1024);
    let (server_end, server_pump) = tokio::io::duplex(64 * 1024);
    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
    let (mut from_client, mut to_client) = tokio::io::split(client_pump);
    let (mut from_server, mut to_server) = tokio::io::split(server_pump);
    tokio::spawn(async move { tokio::io::copy(&mut from_client, &mut to_server).await });
    tokio::spawn(async move {
        tokio::select! {
            _ = tokio::io::copy(&mut from_server, &mut to_client) => {}
            _ = &mut stop_rx => {}
        }
        // both halves stay open, nothing is read any more
        futures::future::pending::<()>().await;
    });
    let server = tokio::spawn(accept_stream(server_end, None, Arc::new(server_config(None))));
    let mut cc = ClientChannelConfig::new("opc.tcp://localhost:4840/test", ChannelSecurity::none());
    cc.request_timeout = Duration::from_secs(60);
    let _client = ClientChannel::connect_stream(client_end, None, cc).await.unwrap();
    let (_rx, sender) = server.await.unwrap().unwrap().split();
    stop_tx.send(()).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let request = read_request(1, 2000);
    for _ in 0..400 {
        let (sender, response) = (sender.clone(), respond(&request));
        tokio::spawn(async move { sender.send(1, response).await });
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    tokio::time::timeout(
        Duration::from_secs(8),
        sender.close(StatusCode::BAD_SECURITY_CHECKS_FAILED),
    )
    .await
    .expect("close() waits for the client");
    assert!(sender.is_closed());
}

/// Issue 10: closing with an error took 5 s.
#[tokio::test]
async fn close_with_an_error_is_quick() {
    let config = Arc::new(server_config(None));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (_rx, tx) = accept(stream, config).await.unwrap().split();
        let start = std::time::Instant::now();
        tx.close(StatusCode::BAD_SHUTDOWN).await;
        start.elapsed()
    });
    let cc = client_config(addr, SecurityPolicy::None, MessageSecurityMode::None, None, None);
    let _channel = ClientChannel::connect(cc).await.unwrap();
    assert!(server.await.unwrap() < Duration::from_secs(2));
}

/// OpenSecureChannel over None.
fn raw_open(
    channel_id: u32,
    sequence_number: u32,
    request_type: SecurityTokenRequestType,
) -> bytes::BytesMut {
    let request: ServiceRequest = OpenSecureChannelRequest {
        request_header: RequestHeader::new(NodeId::NULL, sequence_number, 10_000),
        request_type,
        security_mode: opcua_rs_types::MessageSecurityMode::None,
        requested_lifetime: 3_600_000,
        ..Default::default()
    }
    .into();
    let mut body = Vec::new();
    request.encode_with_type_id(&mut body).unwrap();
    let seal = chunk::AsymmetricSeal {
        channel_id,
        sequence_number,
        request_id: sequence_number,
        policy: SecurityPolicy::None,
        sender_certificate: None,
        sender_key: None,
        receiver_certificate: None,
    };
    chunk::seal_asymmetric(&seal, &body, 65536).unwrap()
}

async fn next_raw(stream: &mut TcpStream) -> Vec<u8> {
    let mut message = vec![0u8; 8];
    stream.read_exact(&mut message).await.unwrap();
    let size = u32::from_le_bytes(message[4..8].try_into().unwrap()) as usize;
    message.resize(size, 0);
    stream.read_exact(&mut message[8..]).await.unwrap();
    message
}

fn u32_at(message: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(message[at..at + 4].try_into().unwrap())
}

/// Issue 17: after two renewals without message in between, the server still used the first token,
/// which the client has forgotten.
#[tokio::test]
async fn two_renewals_in_a_row() {
    let config = Arc::new(server_config(None));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut stream = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
    let (go, wait) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (mut rx, tx) = accept(stream, config).await.unwrap().split();
        let request = rx.recv().await.unwrap().unwrap();
        wait.await.unwrap();
        tx.send(request.request_id, respond(&request.request))
            .await
            .unwrap();
        rx.recv().await
    });
    raw_hello(&mut stream).await;
    stream
        .write_all(&raw_open(0, 1, SecurityTokenRequestType::Issue))
        .await
        .unwrap();
    let channel_id = u32_at(&next_raw(&mut stream).await, 8);
    // a request with the first token (id 1), answered after the renewals
    let mut body = bytes::BytesMut::zeroed(chunk::SYMMETRIC_HEADROOM);
    read_request(1, 1).encode_with_type_id(&mut body).unwrap();
    let info = chunk::ChunkInfo {
        message_type: MessageType::Message,
        chunk_type: ChunkType::Final,
        channel_id,
        token_id: 1,
        sequence_number: 2,
        request_id: 2,
    };
    let keys = SecurityPolicy::None.derive_keys(&[], &[]);
    chunk::seal_symmetric(
        &mut body,
        &info,
        SecurityPolicy::None,
        MessageSecurityMode::None,
        &keys,
    )
    .unwrap();
    stream.write_all(&body).await.unwrap();
    for sequence_number in [3, 4] {
        let renew = raw_open(channel_id, sequence_number, SecurityTokenRequestType::Renew);
        stream.write_all(&renew).await.unwrap();
        assert_eq!(&next_raw(&mut stream).await[..3], b"OPN");
    }
    go.send(()).unwrap();
    let response = next_raw(&mut stream).await;
    assert_eq!(&response[..3], b"MSG");
    assert_eq!(u32_at(&response, 12), 2, "token of the response");
    drop(stream);
    server.await.unwrap();
}

/// Issue 31: a channel being opened has no id yet.
#[tokio::test]
async fn first_open_with_a_channel_id_is_refused() {
    let server = start_server(server_config(None)).await;
    let mut stream = TcpStream::connect(server.addr).await.unwrap();
    raw_hello(&mut stream).await;
    stream
        .write_all(&raw_open(7, 1, SecurityTokenRequestType::Issue))
        .await
        .unwrap();
    let error = read_err(&mut stream).await;
    assert_eq!(error.error, StatusCode::BAD_SECURE_CHANNEL_ID_INVALID);
}

/// Issue 4: a certificate that is not trusted any more kept its channel, renewal after renewal.
#[tokio::test]
async fn renewal_checks_the_client_certificate_again() {
    let (server_pki, client_pki) = trusted_pair(2048, 2048);
    let mut config = server_config(Some(&server_pki));
    config.min_token_lifetime = Duration::from_millis(1000);
    config.max_token_lifetime = Duration::from_millis(2000);
    let server = start_server(config).await;
    let mut cc = client_config(
        server.addr,
        SecurityPolicy::Basic256Sha256,
        MessageSecurityMode::SignAndEncrypt,
        Some(&client_pki),
        Some(&server_pki),
    );
    cc.requested_lifetime = Duration::from_secs(3600);
    let channel = ClientChannel::connect(cc).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1800)).await;
    channel.send(read_request(1, 1)).await.unwrap(); // renewed once
    server_pki.manager.reject(&client_pki.cert).unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while channel.is_connected() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    let errors = server.channel_errors.lock().unwrap();
    assert!(
        errors.iter().any(|e| format!("{e:?}").contains("Untrusted")),
        "{errors:?}"
    );
}
