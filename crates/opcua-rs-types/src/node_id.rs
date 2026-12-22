//! `NodeId` and `ExpandedNodeId` (Part 6, §5.2.2.9-10). Port of node-opcua `node-opcua-nodeid`.

use std::fmt;
use std::str::FromStr;

use bytes::BufMut;

use crate::encoding::{BinaryDecode, BinaryEncode, Decoder, EncodingError, EncodingResult, write_bytes};
use crate::{ByteString, Guid, StatusCode, UaString, base64};

/// Error returned when parsing the textual form of a NodeId, ExpandedNodeId, Guid or
/// QualifiedName.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ParseError {
    /// The text does not follow the `ns=<u16>;<i|s|g|b>=<value>` syntax.
    #[error("invalid NodeId syntax")]
    InvalidSyntax,
    /// The namespace index is not a valid `u16`.
    #[error("invalid namespace index")]
    InvalidNamespace,
    /// The numeric identifier is not a valid `u32`.
    #[error("invalid numeric identifier")]
    InvalidNumeric,
    /// The Guid is malformed.
    #[error("invalid Guid")]
    InvalidGuid,
    /// The opaque identifier is not valid base64.
    #[error("invalid base64 opaque identifier")]
    InvalidBase64,
    /// The server index is not a valid `u32`.
    #[error("invalid server index")]
    InvalidServerIndex,
    /// The name does not match any well-known NodeId.
    #[error("unknown NodeId name")]
    UnknownName,
}

impl From<ParseError> for StatusCode {
    fn from(_: ParseError) -> Self {
        StatusCode::BAD_NODE_ID_INVALID
    }
}

/// The identifier part of a [`NodeId`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Identifier {
    /// `i=` numeric identifier.
    Numeric(u32),
    /// `s=` string identifier.
    String(UaString),
    /// `g=` Guid identifier.
    Guid(Guid),
    /// `b=` opaque identifier.
    ByteString(ByteString),
}

impl Default for Identifier {
    fn default() -> Self {
        Self::Numeric(0)
    }
}

impl From<u32> for Identifier {
    fn from(v: u32) -> Self {
        Self::Numeric(v)
    }
}
impl From<&str> for Identifier {
    fn from(v: &str) -> Self {
        Self::String(v.into())
    }
}
impl From<String> for Identifier {
    fn from(v: String) -> Self {
        Self::String(v.into())
    }
}
impl From<UaString> for Identifier {
    fn from(v: UaString) -> Self {
        Self::String(v)
    }
}
impl From<Guid> for Identifier {
    fn from(v: Guid) -> Self {
        Self::Guid(v)
    }
}
impl From<ByteString> for Identifier {
    fn from(v: ByteString) -> Self {
        Self::ByteString(v)
    }
}

/// Identifier of a node in a server address space.
///
/// The textual form follows node-opcua / Part 6 §5.3.1.10: `i=85`, `ns=2;s=Foo`,
/// `ns=1;g=72962B91-FA75-4AE6-8D28-B404DC7DAF63`, `ns=3;b=AQID` (namespace 0 is omitted).
/// The binary encoding automatically picks the compact two-byte / four-byte forms for
/// small numeric identifiers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId {
    /// Namespace index.
    pub namespace: u16,
    /// Identifier.
    pub identifier: Identifier,
}

const ENC_TWO_BYTE: u8 = 0x00;
const ENC_FOUR_BYTE: u8 = 0x01;
const ENC_NUMERIC: u8 = 0x02;
const ENC_STRING: u8 = 0x03;
const ENC_GUID: u8 = 0x04;
const ENC_BYTE_STRING: u8 = 0x05;
const FLAG_NAMESPACE_URI: u8 = 0x80;
const FLAG_SERVER_INDEX: u8 = 0x40;

impl NodeId {
    /// The null NodeId (`i=0`).
    pub const NULL: NodeId = NodeId::numeric(0, 0);

    /// Build from a namespace and any identifier (`u32`, `&str`, [`Guid`], [`ByteString`]...).
    pub fn new(namespace: u16, identifier: impl Into<Identifier>) -> Self {
        Self {
            namespace,
            identifier: identifier.into(),
        }
    }

    /// A numeric NodeId.
    pub const fn numeric(namespace: u16, value: u32) -> Self {
        Self {
            namespace,
            identifier: Identifier::Numeric(value),
        }
    }

    /// A string NodeId.
    pub fn string(namespace: u16, value: impl Into<String>) -> Self {
        Self {
            namespace,
            identifier: Identifier::String(UaString::new(value)),
        }
    }

    /// A Guid NodeId.
    pub const fn guid(namespace: u16, value: Guid) -> Self {
        Self {
            namespace,
            identifier: Identifier::Guid(value),
        }
    }

    /// An opaque (ByteString) NodeId.
    pub fn opaque(namespace: u16, value: impl Into<Vec<u8>>) -> Self {
        Self {
            namespace,
            identifier: Identifier::ByteString(ByteString::new(value)),
        }
    }

    /// `true` for a null NodeId: namespace 0 and a zero, empty or null identifier.
    pub fn is_null(&self) -> bool {
        self.namespace == 0
            && match &self.identifier {
                Identifier::Numeric(v) => *v == 0,
                Identifier::String(s) => s.is_empty(),
                Identifier::Guid(g) => g.is_null(),
                Identifier::ByteString(b) => b.is_empty(),
            }
    }

    /// The numeric identifier if this NodeId is numeric.
    pub fn as_numeric(&self) -> Option<u32> {
        match self.identifier {
            Identifier::Numeric(v) => Some(v),
            _ => None,
        }
    }

    /// The numeric identifier if this is a numeric NodeId in namespace 0.
    pub fn as_ns0_numeric(&self) -> Option<u32> {
        if self.namespace == 0 {
            self.as_numeric()
        } else {
            None
        }
    }

    /// Parse the textual form like [`FromStr`], and additionally accept the name of a
    /// well-known namespace 0 node (`"ObjectsFolder"`, `"Server_ServerStatus"`,
    /// `"HasComponent"`...) and a bare integer (`"85"`), like node-opcua `resolveNodeId`.
    pub fn resolve(s: &str) -> Result<Self, ParseError> {
        let s = s.trim();
        if let Ok(n) = s.parse::<NodeId>() {
            return Ok(n);
        }
        if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
            return s
                .parse::<u32>()
                .map(|v| NodeId::numeric(0, v))
                .map_err(|_| ParseError::InvalidNumeric);
        }
        crate::generated::node_ids::resolve_name(s).ok_or(ParseError::UnknownName)
    }

    fn encoding_parts(&self) -> (u8, usize) {
        match &self.identifier {
            Identifier::Numeric(v) => {
                if self.namespace == 0 && *v <= 0xFF {
                    (ENC_TWO_BYTE, 2)
                } else if self.namespace <= 0xFF && *v <= 0xFFFF {
                    (ENC_FOUR_BYTE, 4)
                } else {
                    (ENC_NUMERIC, 7)
                }
            }
            Identifier::String(s) => (ENC_STRING, 3 + s.byte_len()),
            Identifier::Guid(_) => (ENC_GUID, 3 + 16),
            Identifier::ByteString(b) => (ENC_BYTE_STRING, 3 + b.byte_len()),
        }
    }

    /// Encode with additional flag bits in the encoding byte (used by ExpandedNodeId).
    pub(crate) fn encode_with_flags<B: BufMut + ?Sized>(&self, buf: &mut B, flags: u8) -> EncodingResult<()> {
        let (enc, _) = self.encoding_parts();
        let ns = self.namespace;
        match &self.identifier {
            Identifier::Numeric(v) => match (enc, u8::try_from(ns), u8::try_from(*v), u16::try_from(*v)) {
                (ENC_TWO_BYTE, _, Ok(b), _) => write_bytes(buf, &[enc | flags, b]),
                (ENC_FOUR_BYTE, Ok(n), _, Ok(w)) => {
                    let [w0, w1] = w.to_le_bytes();
                    write_bytes(buf, &[enc | flags, n, w0, w1])
                }
                _ => {
                    write_bytes(buf, &[ENC_NUMERIC | flags])?;
                    ns.encode(buf)?;
                    v.encode(buf)
                }
            },
            Identifier::String(s) => {
                write_bytes(buf, &[enc | flags])?;
                ns.encode(buf)?;
                s.encode(buf)
            }
            Identifier::Guid(g) => {
                write_bytes(buf, &[enc | flags])?;
                ns.encode(buf)?;
                g.encode(buf)
            }
            Identifier::ByteString(b) => {
                write_bytes(buf, &[enc | flags])?;
                ns.encode(buf)?;
                b.encode(buf)
            }
        }
    }

    /// Decode, returning the NodeId and the flag bits (0xC0) of the encoding byte.
    pub(crate) fn decode_with_flags(dec: &mut Decoder<'_>) -> EncodingResult<(Self, u8)> {
        let b = dec.read_u8()?;
        let flags = b & (FLAG_NAMESPACE_URI | FLAG_SERVER_INDEX);
        let node = match b & 0x3F {
            ENC_TWO_BYTE => NodeId::numeric(0, u32::from(dec.read_u8()?)),
            ENC_FOUR_BYTE => {
                let ns = dec.read_u8()?;
                NodeId::numeric(u16::from(ns), u32::from(dec.read_u16()?))
            }
            ENC_NUMERIC => {
                let ns = dec.read_u16()?;
                NodeId::numeric(ns, dec.read_u32()?)
            }
            ENC_STRING => {
                let ns = dec.read_u16()?;
                NodeId {
                    namespace: ns,
                    identifier: Identifier::String(UaString::decode(dec)?),
                }
            }
            ENC_GUID => {
                let ns = dec.read_u16()?;
                NodeId {
                    namespace: ns,
                    identifier: Identifier::Guid(Guid::decode(dec)?),
                }
            }
            ENC_BYTE_STRING => {
                let ns = dec.read_u16()?;
                // opaque identifiers are bounded by the string limit, not the byte string one
                let limit = dec.options().max_string_length;
                NodeId {
                    namespace: ns,
                    identifier: Identifier::ByteString(ByteString::decode_with_limit(dec, limit)?),
                }
            }
            _ => return Err(EncodingError::InvalidData("unknown NodeId encoding")),
        };
        Ok((node, flags))
    }
}

impl BinaryEncode for NodeId {
    fn byte_len(&self) -> usize {
        self.encoding_parts().1
    }
    fn encode<B: BufMut + ?Sized>(&self, buf: &mut B) -> EncodingResult<()> {
        self.encode_with_flags(buf, 0)
    }
}

impl BinaryDecode for NodeId {
    fn decode(dec: &mut Decoder<'_>) -> EncodingResult<Self> {
        let (node, flags) = Self::decode_with_flags(dec)?;
        if flags != 0 {
            return Err(EncodingError::InvalidData("ExpandedNodeId flags in a NodeId"));
        }
        Ok(node)
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.namespace != 0 {
            write!(f, "ns={};", self.namespace)?;
        }
        match &self.identifier {
            Identifier::Numeric(v) => write!(f, "i={v}"),
            Identifier::String(s) => write!(f, "s={s}"),
            Identifier::Guid(g) => write!(f, "g={g}"),
            Identifier::ByteString(b) => write!(f, "b={}", base64::encode(b.as_bytes())),
        }
    }
}

fn parse_identifier(namespace: u16, s: &str) -> Result<NodeId, ParseError> {
    let (kind, value) = s.split_at_checked(2).ok_or(ParseError::InvalidSyntax)?;
    let identifier = match kind {
        "i=" => Identifier::Numeric(value.parse().map_err(|_| ParseError::InvalidNumeric)?),
        "s=" => Identifier::String(UaString::new(value)),
        "g=" => Identifier::Guid(value.parse()?),
        "b=" => Identifier::ByteString(ByteString::new(
            base64::decode(value).ok_or(ParseError::InvalidBase64)?,
        )),
        _ => return Err(ParseError::InvalidSyntax),
    };
    Ok(NodeId {
        namespace,
        identifier,
    })
}

fn parse_u16_prefix(s: &str) -> Result<u16, ParseError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ParseError::InvalidNamespace);
    }
    s.parse().map_err(|_| ParseError::InvalidNamespace)
}

impl FromStr for NodeId {
    type Err = ParseError;

    /// Parse `i=85`, `ns=2;s=Foo`, `ns=1;g=...`, `ns=3;b=<base64>`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.strip_prefix("ns=") {
            Some(rest) => {
                let (ns, id) = rest.split_once(';').ok_or(ParseError::InvalidSyntax)?;
                parse_identifier(parse_u16_prefix(ns)?, id)
            }
            None => parse_identifier(0, s),
        }
    }
}

impl From<u32> for NodeId {
    /// A numeric NodeId in namespace 0.
    fn from(v: u32) -> Self {
        NodeId::numeric(0, v)
    }
}

impl From<(u16, u32)> for NodeId {
    fn from((ns, v): (u16, u32)) -> Self {
        NodeId::numeric(ns, v)
    }
}

impl From<(u16, &str)> for NodeId {
    fn from((ns, v): (u16, &str)) -> Self {
        NodeId::string(ns, v)
    }
}

impl From<&NodeId> for NodeId {
    fn from(v: &NodeId) -> Self {
        v.clone()
    }
}

/// A NodeId that may be qualified with a namespace URI and a server index.
///
/// Textual form: `svr=1;nsu=http://example.org/;s=Foo` (both prefixes optional).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ExpandedNodeId {
    /// The node id; its namespace index is ignored by receivers when `namespace_uri` is set.
    pub node_id: NodeId,
    /// Namespace URI (null when not specified).
    pub namespace_uri: UaString,
    /// Server index (0 = local server).
    pub server_index: u32,
}

impl ExpandedNodeId {
    /// The null ExpandedNodeId.
    pub const NULL: ExpandedNodeId = ExpandedNodeId {
        node_id: NodeId::NULL,
        namespace_uri: UaString::null(),
        server_index: 0,
    };

    /// A local ExpandedNodeId wrapping `node_id`.
    pub fn new(node_id: impl Into<NodeId>) -> Self {
        Self {
            node_id: node_id.into(),
            namespace_uri: UaString::null(),
            server_index: 0,
        }
    }

    /// `true` when the node id is null and neither URI nor server index is set.
    pub fn is_null(&self) -> bool {
        self.node_id.is_null() && self.namespace_uri.is_null() && self.server_index == 0
    }

    /// `true` if the id refers to the local server and has no namespace URI, i.e. it can be
    /// used as a plain NodeId.
    pub fn is_local(&self) -> bool {
        self.server_index == 0 && self.namespace_uri.is_null()
    }
}

impl From<NodeId> for ExpandedNodeId {
    fn from(n: NodeId) -> Self {
        Self::new(n)
    }
}

impl BinaryEncode for ExpandedNodeId {
    fn byte_len(&self) -> usize {
        let mut n = self.node_id.byte_len();
        if !self.namespace_uri.is_null() {
            n += self.namespace_uri.byte_len();
        }
        if self.server_index != 0 {
            n += 4;
        }
        n
    }
    fn encode<B: BufMut + ?Sized>(&self, buf: &mut B) -> EncodingResult<()> {
        let mut flags = 0;
        if !self.namespace_uri.is_null() {
            flags |= FLAG_NAMESPACE_URI;
        }
        if self.server_index != 0 {
            flags |= FLAG_SERVER_INDEX;
        }
        self.node_id.encode_with_flags(buf, flags)?;
        if !self.namespace_uri.is_null() {
            self.namespace_uri.encode(buf)?;
        }
        if self.server_index != 0 {
            self.server_index.encode(buf)?;
        }
        Ok(())
    }
}

impl BinaryDecode for ExpandedNodeId {
    fn decode(dec: &mut Decoder<'_>) -> EncodingResult<Self> {
        let (node_id, flags) = NodeId::decode_with_flags(dec)?;
        let namespace_uri = if flags & FLAG_NAMESPACE_URI != 0 {
            UaString::decode(dec)?
        } else {
            UaString::null()
        };
        let server_index = if flags & FLAG_SERVER_INDEX != 0 {
            u32::decode(dec)?
        } else {
            0
        };
        Ok(Self {
            node_id,
            namespace_uri,
            server_index,
        })
    }
}

impl fmt::Display for ExpandedNodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.server_index != 0 {
            write!(f, "svr={};", self.server_index)?;
        }
        if let Some(uri) = self.namespace_uri.value() {
            write!(f, "nsu={uri};")?;
            // the namespace URI replaces the index
            let local = NodeId {
                namespace: 0,
                identifier: self.node_id.identifier.clone(),
            };
            return write!(f, "{local}");
        }
        write!(f, "{}", self.node_id)
    }
}

impl FromStr for ExpandedNodeId {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut rest = s;
        let mut server_index = 0;
        if let Some(r) = rest.strip_prefix("svr=") {
            let (v, r) = r.split_once(';').ok_or(ParseError::InvalidSyntax)?;
            server_index = v.parse().map_err(|_| ParseError::InvalidServerIndex)?;
            rest = r;
        }
        let mut namespace_uri = UaString::null();
        if let Some(r) = rest.strip_prefix("nsu=") {
            // the URI ends at the last ';' preceding the identifier
            let pos = ["i=", "s=", "g=", "b="]
                .iter()
                .filter_map(|k| r.find(&format!(";{k}")))
                .min()
                .ok_or(ParseError::InvalidSyntax)?;
            let (uri, id) = r.split_at_checked(pos).ok_or(ParseError::InvalidSyntax)?;
            namespace_uri = UaString::new(uri);
            rest = id.get(1..).ok_or(ParseError::InvalidSyntax)?;
        }
        let node_id = rest.parse()?;
        Ok(Self {
            node_id,
            namespace_uri,
            server_index,
        })
    }
}
