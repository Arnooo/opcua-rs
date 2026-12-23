//! Packet analyser (port of node-opcua-packet-analyzer): explains the OPC UA TCP messages of a
//! capture, from the message header to the fields of the service.
//!
//! [`decode`] never fails: what cannot be explained is reported in the packets. Encrypted
//! messages show their headers only. The input is untrusted: sizes, nesting and the text produced
//! are bounded.
//!
//! ```
//! use opcua_rs_cli::decode::{DecodeOptions, decode, parse_input};
//! use opcua_rs_cli::args::Format;
//!
//! let bytes = parse_input(b"41434b461c000000 00000000 00200000 00200000 00000000 00000000", Format::Auto)?;
//! let packets = decode(&bytes, &DecodeOptions::default());
//! assert_eq!(packets[0].kind, "ACK");
//! # Ok::<(), String>(())
//! ```

use std::collections::HashMap;
use std::fmt::{self, Write as _};
use std::io::Read;

use opcua_rs_secure_channel::chunk::AsymmetricSecurityHeader;
use opcua_rs_transport::{
    AcknowledgeMessage, AssemblerLimits, ChunkAssembler, ChunkType, ErrorMessage, HelloMessage,
    MESSAGE_HEADER_SIZE, MessageHeader, MessageType, ReverseHelloMessage,
};
use opcua_rs_types::{Decoder, DecodingOptions, ServiceRequest, ServiceResponse, type_name_by_encoding_id};

use crate::args::{DecodeArgs, Format};
use crate::error::CliError;
use crate::output::{Json, Output};

/// Largest input accepted.
pub const MAX_INPUT: usize = 64 * 1024 * 1024;
/// Packets explained at most.
const MAX_PACKETS: usize = 100_000;
/// Secure channels followed at most.
const MAX_CHANNELS: usize = 1_000;
/// Longest hexadecimal extract shown.
const MAX_HEX: usize = 64;

/// Characters of the text of all the bodies: the text is much larger than the messages.
const MAX_TEXT: usize = 64 * 1024 * 1024;

/// Options of [`decode`].
#[derive(Debug, Clone)]
pub struct DecodeOptions {
    /// Size of the signature at the end of the chunks of a signed channel.
    pub signature: usize,
    /// Characters of the text of a body.
    pub max_body: usize,
    /// Do not decode the services.
    pub headers_only: bool,
}

impl Default for DecodeOptions {
    fn default() -> Self {
        Self {
            signature: 0,
            max_body: 100_000,
            headers_only: false,
        }
    }
}

/// One message chunk of the capture.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Packet {
    /// Position in the input.
    pub offset: usize,
    /// Size of the chunk (or of the rest of the input when it is not a message).
    pub size: usize,
    /// `HEL`, `ACK`, `ERR`, `RHE`, `OPN`, `MSG`, `CLO`, `SERVICE` (a service without transport
    /// header), or `?`.
    pub kind: String,
    /// Fields of the headers: name and value.
    pub headers: Vec<(&'static str, String)>,
    /// Name of the service, e.g. `ReadRequest`.
    pub service: Option<String>,
    /// The fields of the service.
    pub body: Option<String>,
    /// What could not be decoded, or is worth knowing.
    pub note: Option<String>,
}

/// Bytes of a string of hexadecimal digits.
pub(crate) fn parse_digits(text: &str) -> Option<Vec<u8>> {
    let digits: Vec<u8> = text
        .bytes()
        .map(|b| char::from(b).to_digit(16).and_then(|d| u8::try_from(d).ok()))
        .collect::<Option<_>>()?;
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    Some(
        digits
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[high, low]| high << 4 | low)
            .collect(),
    )
}

/// The hexadecimal digits of one line of a dump: an offset at the start and the text column at
/// the end are removed.
fn hex_line(line: &str) -> Option<Vec<u8>> {
    let line = line.trim_end_matches('\r');
    // "00000010: 4845 4c46  HELF" (xxd), "00000010  48 45 |HE|" (hexdump), "0010   48 45   HE"
    let (line, offset) = match line.split_once(':') {
        Some((o, rest)) if o.trim().len() >= 4 && o.trim().bytes().all(|b| b.is_ascii_hexdigit()) => {
            (rest, true)
        }
        _ => (line, false),
    };
    let line = line.split('|').next().unwrap_or_default();
    let mut words = line.split_whitespace().peekable();
    if !offset
        && let Some(first) = words.peek()
        && matches!(first.len(), 4 | 7 | 8)
        && line
            .trim_start()
            .get(first.len()..)
            .is_some_and(|r| r.starts_with("  "))
    {
        words.next();
    }
    // the text column is separated by two spaces or more
    let hex_part = match offset {
        true => line.trim_start().split("  ").next().unwrap_or_default(),
        false => line,
    };
    if offset {
        words = hex_part.split_whitespace().peekable();
    }
    let mut out = Vec::new();
    for w in words {
        let w = w.strip_prefix("0x").unwrap_or(w).trim_end_matches(',');
        match parse_digits(w) {
            Some(b) => out.extend(b),
            // start of the text column
            None if !out.is_empty() => break,
            None => return None,
        }
    }
    Some(out)
}

/// The bytes given by the user. A Wireshark dump ("Copy as Hex Dump") has 16 bytes per line and
/// its text column is ignored.
pub fn parse_input(input: &[u8], format: Format) -> Result<Vec<u8>, String> {
    if input.len() > MAX_INPUT {
        return Err(format!("the input is larger than {MAX_INPUT} bytes"));
    }
    let hexadecimal = || -> Option<Vec<u8>> {
        let text = std::str::from_utf8(input).ok()?;
        // digits only, whatever the spacing
        let digits: String = text.split_whitespace().collect();
        if let Some(b) = parse_digits(digits.strip_prefix("0x").unwrap_or(&digits)) {
            return Some(b);
        }
        let mut out = Vec::new();
        let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
        // hexdump ends with the total size alone on its line
        let total = |l: &str| lines.len() > 1 && l.trim().len() == 8 && !l.contains(' ');
        let lines = match lines.split_last() {
            Some((last, others)) if total(last) && others.iter().all(|l| l.contains("  ")) => others,
            _ => &lines,
        };
        for line in lines {
            let mut bytes = hex_line(line)?;
            // the text column may look like digits: a line of a dump has at most 16 bytes
            if lines.len() > 1 {
                bytes.truncate(16);
            }
            out.extend(bytes);
        }
        Some(out)
    };
    match format {
        Format::Raw => Ok(input.to_vec()),
        Format::Hex => hexadecimal().ok_or_else(|| "the input is not hexadecimal text".to_owned()),
        Format::Auto => Ok(hexadecimal()
            .filter(|b| !b.is_empty())
            .unwrap_or_else(|| input.to_vec())),
    }
}

/// Text limited to a number of bytes; the formatting stops there.
struct Bounded {
    text: String,
    max: usize,
    full: bool,
}

impl fmt::Write for Bounded {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let room = self.max.saturating_sub(self.text.len());
        if s.len() <= room {
            self.text.push_str(s);
            return Ok(());
        }
        for c in s.chars() {
            if self.text.len() + c.len_utf8() > self.max {
                break;
            }
            self.text.push(c);
        }
        self.full = true;
        Err(fmt::Error)
    }
}

fn pretty(value: &dyn fmt::Debug, max: usize) -> (String, bool) {
    let mut out = Bounded {
        text: String::new(),
        max,
        full: false,
    };
    let _ = write!(out, "{value:#?}");
    (out.text, out.full)
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::new();
    for b in bytes.iter().take(MAX_HEX) {
        let _ = write!(s, "{b:02x}");
    }
    if bytes.len() > MAX_HEX {
        let _ = write!(s, "... ({} bytes)", bytes.len());
    }
    s
}

fn limits() -> DecodingOptions {
    DecodingOptions {
        max_message_size: MAX_INPUT,
        max_decoded_memory: 64 * 1024 * 1024,
        ..Default::default()
    }
}

fn u32_at(data: &[u8], offset: usize) -> Option<u32> {
    let b = data.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes(b.try_into().ok()?))
}

/// Decodes a service (type id and body).
fn service(body: &[u8], max_text: usize, packet: &mut Packet) -> Result<(), String> {
    let limits = limits();
    let mut dec = Decoder::new(body, &limits);
    let id: opcua_rs_types::NodeId = dec.decode().map_err(|e| e.to_string())?;
    let name = id
        .as_ns0_numeric()
        .and_then(type_name_by_encoding_id)
        .ok_or_else(|| format!("unknown message type {id}"))?;
    let mut dec = Decoder::new(body, &limits);
    let (text, full) = if name.ends_with("Request") {
        packet.service = Some(name.to_owned());
        let m = ServiceRequest::decode_with_type_id(&mut dec).map_err(|e| e.to_string())?;
        pretty(&m, max_text)
    } else {
        packet.service = Some(name.to_owned());
        let m = ServiceResponse::decode_with_type_id(&mut dec).map_err(|e| e.to_string())?;
        pretty(&m, max_text)
    };
    packet.body = Some(text);
    let rest = dec.remaining();
    packet.note = match (full, rest) {
        (true, _) => Some("the body is longer (--max-body, or the limit for the whole input)".into()),
        (_, 0) => None,
        (_, n) => Some(format!(
            "{n} bytes after the service: {} (a signature?)",
            hex(dec.rest())
        )),
    };
    Ok(())
}

#[derive(Default)]
struct Channels {
    assemblers: HashMap<u32, ChunkAssembler>,
    /// Characters of the bodies so far.
    text: usize,
}

impl Channels {
    /// Characters left for the next body.
    fn max_text(&self, options: &DecodeOptions) -> usize {
        options.max_body.min(MAX_TEXT.saturating_sub(self.text))
    }

    fn push(
        &mut self,
        channel: u32,
        request: u32,
        chunk: ChunkType,
        body: &[u8],
    ) -> Result<Option<Vec<u8>>, String> {
        if self.assemblers.len() >= MAX_CHANNELS && !self.assemblers.contains_key(&channel) {
            return Err("too many channels".into());
        }
        self.assemblers
            .entry(channel)
            .or_insert_with(|| {
                ChunkAssembler::new(AssemblerLimits {
                    max_message_size: MAX_INPUT,
                    max_buffered_bytes: MAX_INPUT,
                    max_chunk_count: 0,
                    max_partial_messages: 1_000,
                })
            })
            .push(request, chunk, body.to_vec().into())
            .map(|b| b.map(|b| b.to_vec()))
            .map_err(|e| e.to_string())
    }
}

/// Explains one `MSG`, `OPN` or `CLO` chunk.
fn secure(chunk: &[u8], header: &MessageHeader, o: &DecodeOptions, channels: &mut Channels, p: &mut Packet) {
    let channel = u32_at(chunk, 8).unwrap_or(0);
    p.headers.push(("secureChannelId", channel.to_string()));
    let mut at = 12;
    let mut encrypted = None;
    if header.message_type == MessageType::OpenSecureChannel {
        match AsymmetricSecurityHeader::decode(chunk.get(at..).unwrap_or_default()) {
            Ok((h, n)) => {
                at += n;
                p.headers
                    .push(("securityPolicyUri", h.security_policy_uri.clone()));
                if let Some(c) = &h.sender_certificate {
                    let subject = opcua_rs_crypto::Certificate::from_der(c).map_or_else(
                        |_| hex(c),
                        |c| format!("{} ({})", c.subject(), c.thumbprint_hex()),
                    );
                    p.headers.push(("senderCertificate", subject));
                }
                if let Some(t) = &h.receiver_certificate_thumbprint {
                    p.headers.push(("receiverCertificateThumbprint", hex(t)));
                }
                if !h.security_policy_uri.is_empty() && !h.security_policy_uri.ends_with("#None") {
                    encrypted = Some("the body is encrypted for the receiver");
                }
            }
            Err(e) => {
                p.note = Some(format!("invalid security header: {e}"));
                return;
            }
        }
    } else {
        match u32_at(chunk, at) {
            Some(token) => p.headers.push(("tokenId", token.to_string())),
            None => {
                p.note = Some("truncated security header".into());
                return;
            }
        }
        at += 4;
    }
    if let Some(note) = encrypted {
        p.note = Some(note.into());
        return;
    }
    let (Some(sequence), Some(request)) = (u32_at(chunk, at), u32_at(chunk, at + 4)) else {
        p.note = Some("truncated sequence header".into());
        return;
    };
    let body = chunk.get(at + 8..).unwrap_or_default();
    let body = body
        .get(..body.len().saturating_sub(o.signature))
        .unwrap_or_default();
    // encrypted chunks have random sequence headers: they are shown only when the body makes sense
    let sequence_header = [
        ("sequenceNumber", sequence.to_string()),
        ("requestId", request.to_string()),
    ];
    if header.chunk_type == ChunkType::Abort {
        p.headers.extend(sequence_header);
        p.note = Some(match ErrorMessage::decode(body) {
            Ok(e) => format!("message aborted: {} {}", e.error, e.reason),
            Err(_) => "message aborted".into(),
        });
        let _ = channels.push(channel, request, ChunkType::Abort, &[]);
        return;
    }
    let complete = match channels.push(channel, request, header.chunk_type, body) {
        Ok(Some(b)) => b,
        Ok(None) => {
            p.headers.extend(sequence_header);
            p.note = Some(format!(
                "{} bytes of a message continued in another chunk",
                body.len()
            ));
            return;
        }
        Err(e) => {
            p.note = Some(e);
            return;
        }
    };
    if o.headers_only {
        p.headers.extend(sequence_header);
        return;
    }
    let result = service(&complete, channels.max_text(o), p);
    channels.text += p.body.as_ref().map_or(0, String::len);
    match result {
        Ok(()) => p.headers.extend(sequence_header),
        Err(e) if p.service.is_some() => {
            p.headers.extend(sequence_header);
            p.note = Some(format!("malformed body: {e}"));
        }
        Err(e) => {
            p.note = Some(format!(
                "the body cannot be decoded ({e}): encrypted (mode SignAndEncrypt), or incomplete capture"
            ));
        }
    }
}

fn connection(chunk: &[u8], t: MessageType, p: &mut Packet) {
    let body = chunk.get(MESSAGE_HEADER_SIZE..).unwrap_or_default();
    let sizes = |version: u32, receive: u32, send: u32, message: u32, chunks: u32| {
        vec![
            ("protocolVersion", version.to_string()),
            ("receiveBufferSize", receive.to_string()),
            ("sendBufferSize", send.to_string()),
            ("maxMessageSize", message.to_string()),
            ("maxChunkCount", chunks.to_string()),
        ]
    };
    let fields = match t {
        MessageType::Hello => HelloMessage::decode(body).map(|m| {
            let mut f = sizes(
                m.protocol_version,
                m.receive_buffer_size,
                m.send_buffer_size,
                m.max_message_size,
                m.max_chunk_count,
            );
            f.push(("endpointUrl", m.endpoint_url));
            f
        }),
        MessageType::Acknowledge => AcknowledgeMessage::decode(body).map(|m| {
            sizes(
                m.protocol_version,
                m.receive_buffer_size,
                m.send_buffer_size,
                m.max_message_size,
                m.max_chunk_count,
            )
        }),
        MessageType::Error => {
            ErrorMessage::decode(body).map(|m| vec![("error", m.error.to_string()), ("reason", m.reason)])
        }
        _ => ReverseHelloMessage::decode(body)
            .map(|m| vec![("serverUri", m.server_uri), ("endpointUrl", m.endpoint_url)]),
    };
    match fields {
        Ok(f) => p.headers = f,
        Err(e) => p.note = Some(format!("malformed message: {e}")),
    }
}

/// Explains every message of a TCP stream (or a single service without its headers).
pub fn decode(bytes: &[u8], options: &DecodeOptions) -> Vec<Packet> {
    let mut packets = Vec::new();
    let mut channels = Channels::default();
    let mut offset = 0usize;
    while let Some(rest) = bytes.get(offset..).filter(|r| !r.is_empty()) {
        let mut p = Packet {
            offset,
            size: rest.len(),
            kind: "?".into(),
            ..Default::default()
        };
        if packets.len() >= MAX_PACKETS {
            p.note = Some(format!("more than {MAX_PACKETS} messages: the rest is ignored"));
            packets.push(p);
            break;
        }
        let header = rest
            .first_chunk::<MESSAGE_HEADER_SIZE>()
            .ok_or_else(|| "truncated message header".to_owned())
            .and_then(|h| MessageHeader::decode(*h).map_err(|e| e.to_string()));
        let header = match header {
            Ok(h) => h,
            Err(e) => {
                // a service alone
                if offset == 0 && service(rest, channels.max_text(options), &mut p).is_ok() {
                    p.kind = "SERVICE".into();
                } else {
                    p.service = None;
                    p.note = Some(format!("not an OPC UA TCP message ({e}): {}", hex(rest)));
                }
                packets.push(p);
                break;
            }
        };
        let [a, b, c] = header.message_type.as_bytes();
        p.kind = [a, b, c].map(char::from).iter().collect();
        let chunk_type = char::from(header.chunk_type.as_byte());
        let size = usize::try_from(header.message_size).unwrap_or(usize::MAX);
        let Some(chunk) = rest.get(..size) else {
            p.headers.push(("chunkType", chunk_type.to_string()));
            p.note = Some(format!(
                "truncated: {size} bytes announced, {} available",
                rest.len()
            ));
            packets.push(p);
            break;
        };
        p.size = size;
        if header.message_type.is_secure() {
            p.headers.push(("chunkType", chunk_type.to_string()));
            secure(chunk, &header, options, &mut channels, &mut p);
        } else {
            connection(chunk, header.message_type, &mut p);
        }
        packets.push(p);
        // a header announces at least its own size
        offset += size.max(MESSAGE_HEADER_SIZE);
    }
    packets
}

fn read_input(args: &DecodeArgs) -> Result<Vec<u8>, CliError> {
    if let Some(text) = &args.hex {
        return parse_input(text.as_bytes(), Format::Hex).map_err(CliError::Usage);
    }
    let failed = |e: std::io::Error| CliError::usage(format!("{}: {e}", args.file));
    let mut bytes = Vec::new();
    let max = u64::try_from(MAX_INPUT).unwrap_or(u64::MAX) + 1;
    if args.file == "-" {
        std::io::stdin()
            .take(max)
            .read_to_end(&mut bytes)
            .map_err(failed)?;
    } else {
        std::fs::File::open(&args.file)
            .and_then(|f| f.take(max).read_to_end(&mut bytes))
            .map_err(failed)?;
    }
    parse_input(&bytes, args.format).map_err(CliError::Usage)
}

pub(crate) fn run(args: &DecodeArgs, out: &mut Output) -> Result<(), CliError> {
    let bytes = read_input(args)?;
    let options = DecodeOptions {
        signature: args.signature,
        max_body: args.max_body,
        headers_only: args.headers,
    };
    let packets = decode(&bytes, &options);
    let mut unknown = 0;
    for p in &packets {
        unknown += usize::from(p.kind == "?");
        if out.is_json() {
            let headers = p.headers.iter().map(|(k, v)| (*k, Json::text(v))).collect();
            out.json(&Json::Object(vec![
                ("offset", Json::count(p.offset)),
                ("size", Json::count(p.size)),
                ("type", Json::text(&p.kind)),
                ("headers", Json::Object(headers)),
                ("service", p.service.as_ref().map_or(Json::Null, Json::text)),
                ("body", p.body.as_ref().map_or(Json::Null, Json::text)),
                ("note", p.note.as_ref().map_or(Json::Null, Json::text)),
            ]))?;
            continue;
        }
        let service = p.service.as_deref().unwrap_or_default();
        out.line(format!("#{} {} {} bytes {service}", p.offset, p.kind, p.size).trim_end())?;
        for (name, v) in &p.headers {
            out.line(format!("  {name}: {v}"))?;
        }
        for line in p.body.iter().flat_map(|b| b.lines()) {
            out.line(format!("  {line}"))?;
        }
        if let Some(n) = &p.note {
            out.line(format!("  note: {n}"))?;
        }
    }
    if unknown > 0 || packets.is_empty() {
        return Err(CliError::usage(
            "the input holds something else than OPC UA TCP messages",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use opcua_rs_types::{ReadRequest, ReadValueId, RequestHeader, VariableId};

    fn request() -> Vec<u8> {
        let m = ServiceRequest::from(ReadRequest {
            request_header: RequestHeader {
                request_handle: 7,
                ..Default::default()
            },
            nodes_to_read: Some(vec![ReadValueId::value_of(VariableId::Server_ServerStatus)]),
            ..Default::default()
        });
        let mut b = Vec::new();
        m.encode_with_type_id(&mut b).unwrap();
        b
    }

    fn chunk(t: &[u8; 4], body: &[u8], sequence: u32) -> Vec<u8> {
        let mut b = t.to_vec();
        b.extend(u32::try_from(24 + body.len()).unwrap().to_le_bytes());
        for v in [5u32, 1, sequence, 9] {
            b.extend(v.to_le_bytes());
        }
        b.extend(body);
        b
    }

    #[test]
    fn chunked_message() {
        let body = request();
        let (a, b) = body.split_at(20);
        let mut stream = chunk(b"MSGC", a, 1);
        stream.extend(chunk(b"MSGF", b, 2));
        let p = decode(&stream, &DecodeOptions::default());
        assert_eq!(p.len(), 2);
        assert!(p[0].service.is_none() && p[0].note.is_some());
        assert_eq!(p[1].service.as_deref(), Some("ReadRequest"));
        assert!(p[1].body.as_ref().unwrap().contains("request_handle: 7"));
        assert!(p[1].headers.contains(&("requestId", "9".into())));
        assert_eq!(p[1].note, None);
        // a signature
        let mut signed = body.clone();
        signed.extend([0xAA; 32]);
        let signed = chunk(b"MSGF", &signed, 1);
        let p = decode(&signed, &DecodeOptions::default());
        assert!(p[0].note.as_ref().unwrap().contains("32 bytes after"));
        let o = DecodeOptions {
            signature: 32,
            ..Default::default()
        };
        assert_eq!(decode(&signed, &o)[0].note, None);
    }

    #[test]
    fn service_alone_and_garbage() {
        let p = decode(&request(), &DecodeOptions::default());
        assert_eq!((p[0].kind.as_str(), p.len()), ("SERVICE", 1));
        let p = decode(b"GET / HTTP/1.1", &DecodeOptions::default());
        assert_eq!(p[0].kind, "?");
        assert!(decode(b"", &DecodeOptions::default()).is_empty());
        let encrypted = chunk(b"MSGF", &[0x5A; 64], 1);
        let p = decode(&encrypted, &DecodeOptions::default());
        assert!(p[0].note.as_ref().unwrap().contains("encrypted"));
        let mut cut = chunk(b"MSGF", &request(), 1);
        cut.truncate(40);
        let p = decode(&cut, &DecodeOptions::default());
        assert!(p[0].note.as_ref().unwrap().starts_with("truncated"));
    }

    #[test]
    fn bounded_text() {
        let o = DecodeOptions {
            max_body: 50,
            ..Default::default()
        };
        let p = decode(&request(), &o);
        assert_eq!(p[0].body.as_ref().unwrap().len(), 50);
        assert!(p[0].note.as_ref().unwrap().contains("--max-body"));
    }

    /// A null value takes one byte in a message, and several lines of text.
    #[test]
    fn total_text_is_bounded() {
        use opcua_rs_types::{DataValue, ReadResponse};
        let m = ServiceResponse::from(ReadResponse {
            results: Some(vec![DataValue::default(); 1_000]),
            ..Default::default()
        });
        let mut body = Vec::new();
        m.encode_with_type_id(&mut body).unwrap();
        let mut stream = Vec::new();
        for i in 0..1_500 {
            stream.extend(chunk(b"MSGF", &body, i));
        }
        let p = decode(&stream, &DecodeOptions::default());
        assert_eq!(p.len(), 1_500);
        let text: usize = p.iter().filter_map(|p| p.body.as_ref()).map(String::len).sum();
        assert!(text <= MAX_TEXT, "{text}");
        assert!(p[1_499].service.is_some() && p[1_499].note.is_some());
    }

    #[test]
    fn hexadecimal_formats() {
        let expected = b"HELF\x20\x00\x00\x00\x00\x00\x00\x00\x00\x20\x00\x00\xAB".to_vec();
        for text in [
            "48454c4620000000 00000000 00200000ab",
            "0x48454C462000000000000000 00200000AB",
            "00000000: 4845 4c46 2000 0000 0000 0000 0020 0000  HELF .......  ..\n00000010: ab                                       .\n",
            "00000000  48 45 4c 46 20 00 00 00  00 00 00 00 00 20 00 00  |HELF ........ ..|\n00000010  ab  |.|\n00000011\n",
            "0000   48 45 4c 46 20 00 00 00 00 00 00 00 00 20 00 00   HELF ........ ..\n0010   ab   .\n",
        ] {
            let b = parse_input(text.as_bytes(), Format::Auto).unwrap();
            assert_eq!(b, expected, "{text}");
        }
        assert_eq!(parse_input(&expected, Format::Auto).unwrap(), expected);
        assert!(parse_input(b"hello", Format::Hex).is_err());
        assert_eq!(parse_input(b"abcd", Format::Raw).unwrap(), b"abcd");
    }
}
