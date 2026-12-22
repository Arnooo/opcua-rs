//! Hello / Acknowledge exchange over an async stream.

use std::time::Duration;

use futures::StreamExt;
use opcua_rs_types::StatusCode;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio_util::codec::FramedRead;

use crate::codec::{Chunk, TcpCodec};
use crate::header::MessageType;
use crate::limits::{
    NegotiatedLimits, PROTOCOL_VERSION, TransportLimits, negotiate_client, negotiate_server,
};
use crate::messages::{AcknowledgeMessage, ErrorMessage, HelloMessage};
use crate::{TransportError, TransportResult};

/// Deadline for writing an `ERR` message before closing.
const ERROR_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

/// Reads the next chunk; end of stream maps to [`TransportError::Closed`].
pub async fn next_chunk<R: AsyncRead + Unpin>(
    reader: &mut FramedRead<R, TcpCodec>,
) -> TransportResult<Chunk> {
    match reader.next().await {
        Some(r) => r,
        None => Err(TransportError::Closed),
    }
}

/// Best-effort: writes an `ERR` message for `error` (when it carries a status code),
/// flushes and shuts the writer down. Errors are ignored.
pub async fn send_error_and_close<W: AsyncWrite + Unpin>(writer: &mut W, status: StatusCode, reason: &str) {
    let msg = ErrorMessage::new(status, reason).encode();
    let _ = tokio::time::timeout(ERROR_WRITE_TIMEOUT, async {
        writer.write_all(&msg).await?;
        writer.flush().await?;
        writer.shutdown().await
    })
    .await;
}

/// The status code to report in an `ERR` message for a local error, if any (I/O errors and
/// closed connections are not reported).
pub fn reportable_status(e: &TransportError) -> Option<(StatusCode, String)> {
    match e {
        TransportError::Status(code, reason) => Some((*code, reason.clone())),
        TransportError::Timeout => Some((StatusCode::BAD_TIMEOUT, "timeout".into())),
        TransportError::Io(_) | TransportError::Closed => None,
    }
}

/// Server side of the connection handshake: waits at most `timeout` for a valid `HEL`,
/// answers with `ACK` and raises the codec's chunk size limit to the negotiated receive
/// buffer size.
///
/// On failure an `ERR` message is sent (when meaningful) and the writer is shut down.
pub async fn server_handshake<R, W>(
    reader: &mut FramedRead<R, TcpCodec>,
    writer: &mut W,
    limits: &TransportLimits,
    timeout: Duration,
) -> TransportResult<(HelloMessage, NegotiatedLimits)>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let result = tokio::time::timeout(timeout, async {
        let chunk = next_chunk(reader).await?;
        if chunk.header.message_type != MessageType::Hello {
            return Err(TransportError::status(
                StatusCode::BAD_TCP_MESSAGE_TYPE_INVALID,
                "expected a Hello message",
            ));
        }
        let hello = HelloMessage::decode(chunk.body())?;
        let (ack, negotiated) = negotiate_server(limits, &hello)?;
        writer.write_all(&ack.encode()).await?;
        writer.flush().await?;
        Ok((hello, negotiated))
    })
    .await
    .unwrap_or(Err(TransportError::Timeout));
    match result {
        Ok((hello, negotiated)) => {
            reader
                .decoder_mut()
                .set_max_chunk_size(negotiated.receive_buffer_size as usize);
            Ok((hello, negotiated))
        }
        Err(e) => {
            if let Some((code, reason)) = reportable_status(&e) {
                send_error_and_close(writer, code, &reason).await;
            }
            Err(e)
        }
    }
}

/// Client side of the connection handshake: sends `HEL`, waits at most `timeout` for the
/// `ACK` (an `ERR` answer becomes [`TransportError::Status`]) and raises the codec's chunk
/// size limit to the negotiated receive buffer size.
pub async fn client_handshake<R, W>(
    reader: &mut FramedRead<R, TcpCodec>,
    writer: &mut W,
    limits: &TransportLimits,
    endpoint_url: &str,
    timeout: Duration,
) -> TransportResult<NegotiatedLimits>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    limits.validate()?;
    let hello = HelloMessage {
        protocol_version: PROTOCOL_VERSION,
        receive_buffer_size: limits.receive_buffer_size,
        send_buffer_size: limits.send_buffer_size,
        max_message_size: limits.max_message_size,
        max_chunk_count: limits.max_chunk_count,
        endpoint_url: endpoint_url.to_owned(),
    }
    .encode()?;
    let negotiated = tokio::time::timeout(timeout, async {
        writer.write_all(&hello).await?;
        writer.flush().await?;
        let chunk = next_chunk(reader).await?;
        match chunk.header.message_type {
            MessageType::Acknowledge => negotiate_client(limits, &AcknowledgeMessage::decode(chunk.body())?),
            MessageType::Error => Err(ErrorMessage::decode(chunk.body())?.into_error()),
            _ => Err(TransportError::status(
                StatusCode::BAD_TCP_MESSAGE_TYPE_INVALID,
                "expected an Acknowledge message",
            )),
        }
    })
    .await
    .unwrap_or(Err(TransportError::Timeout))?;
    reader
        .decoder_mut()
        .set_max_chunk_size(negotiated.receive_buffer_size as usize);
    Ok(negotiated)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use tokio::io::{AsyncReadExt, split};

    #[tokio::test]
    async fn client_server_handshake() {
        let (a, b) = tokio::io::duplex(65536);
        let server = tokio::spawn(async move {
            let (r, mut w) = split(b);
            let mut reader = FramedRead::new(r, TcpCodec::default());
            let limits = TransportLimits {
                receive_buffer_size: 32768,
                ..Default::default()
            };
            let res = server_handshake(&mut reader, &mut w, &limits, Duration::from_secs(5)).await;
            (res, reader.decoder().max_chunk_size())
        });
        let (r, mut w) = split(a);
        let mut reader = FramedRead::new(r, TcpCodec::default());
        let limits = TransportLimits::default();
        let neg = client_handshake(
            &mut reader,
            &mut w,
            &limits,
            "opc.tcp://x:1",
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(neg.send_buffer_size, 32768);
        assert_eq!(neg.receive_buffer_size, 65536);
        assert_eq!(reader.decoder().max_chunk_size(), 65536);
        let (res, server_max) = server.await.unwrap();
        let (hello, sneg) = res.unwrap();
        assert_eq!(hello.endpoint_url, "opc.tcp://x:1");
        assert_eq!(sneg.receive_buffer_size, 32768);
        assert_eq!(server_max, 32768);
    }

    #[tokio::test]
    async fn server_hello_timeout_sends_err() {
        let (a, b) = tokio::io::duplex(65536);
        let server = tokio::spawn(async move {
            let (r, mut w) = split(b);
            let mut reader = FramedRead::new(r, TcpCodec::default());
            server_handshake(
                &mut reader,
                &mut w,
                &TransportLimits::default(),
                Duration::from_millis(100),
            )
            .await
        });
        let (mut r, mut w) = split(a);
        // slowloris: half a header
        w.write_all(b"HELF").await.unwrap();
        let res = server.await.unwrap();
        assert!(matches!(res, Err(TransportError::Timeout)));
        let mut buf = Vec::new();
        r.read_to_end(&mut buf).await.unwrap();
        assert_eq!(&buf[..4], b"ERRF");
        let err = ErrorMessage::decode(&buf[8..]).unwrap();
        assert_eq!(err.error, StatusCode::BAD_TIMEOUT);
    }

    #[tokio::test]
    async fn server_rejects_non_hello() {
        let (a, b) = tokio::io::duplex(65536);
        let server = tokio::spawn(async move {
            let (r, mut w) = split(b);
            let mut reader = FramedRead::new(r, TcpCodec::default());
            server_handshake(
                &mut reader,
                &mut w,
                &TransportLimits::default(),
                Duration::from_secs(5),
            )
            .await
        });
        let (mut r, mut w) = split(a);
        w.write_all(b"MSGF\x0c\0\0\0\0\0\0\0").await.unwrap();
        let e = server.await.unwrap().unwrap_err();
        assert_eq!(e.status_code(), StatusCode::BAD_TCP_MESSAGE_TYPE_INVALID);
        let mut buf = Vec::new();
        r.read_to_end(&mut buf).await.unwrap();
        let err = ErrorMessage::decode(&buf[8..]).unwrap();
        assert_eq!(err.error, StatusCode::BAD_TCP_MESSAGE_TYPE_INVALID);
    }

    #[tokio::test]
    async fn client_gets_err() {
        let (a, b) = tokio::io::duplex(65536);
        tokio::spawn(async move {
            let (mut r, mut w) = split(b);
            let mut buf = [0u8; 64];
            let _ = r.read(&mut buf).await;
            send_error_and_close(&mut w, StatusCode::BAD_TCP_SERVER_TOO_BUSY, "busy").await;
        });
        let (r, mut w) = split(a);
        let mut reader = FramedRead::new(r, TcpCodec::default());
        let e = client_handshake(
            &mut reader,
            &mut w,
            &TransportLimits::default(),
            "opc.tcp://x:1",
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
        assert_eq!(e.status_code(), StatusCode::BAD_TCP_SERVER_TOO_BUSY);
        assert!(e.to_string().contains("busy"));
    }
}
