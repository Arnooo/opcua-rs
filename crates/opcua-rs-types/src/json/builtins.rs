//! JSON encoding of the scalar built-in types (Part 6, §5.4.2).

use super::{
    JsonDecode, JsonDecoder, JsonEncode, JsonEncoder, JsonEncoding, JsonValue, OPC_UA_NAMESPACE_URI, member,
};
use crate::encoding::{EncodingError, EncodingResult};
use crate::{
    ByteString, DateTime, ExpandedNodeId, Guid, Identifier, LocalizedText, NodeId, QualifiedName, StatusCode,
    UaString, XmlElement,
};

fn invalid(what: &'static str) -> EncodingError {
    EncodingError::InvalidData(what)
}

/// The text of a number, or of a string holding a number.
fn number_text<'v>(value: &'v JsonValue<'_>, what: &'static str) -> EncodingResult<&'v str> {
    match value {
        JsonValue::Number(s) => Ok(s),
        JsonValue::String(s) => Ok(s.trim()),
        _ => Err(invalid(what)),
    }
}

fn integer(value: &JsonValue<'_>) -> EncodingResult<i128> {
    number_text(value, "expected a JSON integer")?
        .parse::<i128>()
        .map_err(|_| invalid("expected a JSON integer"))
}

macro_rules! json_integers {
    ($($t:ty),*) => {$(
        impl JsonEncode for $t {
            fn json_encode(&self, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {
                enc.write_i64(i64::from(*self));
                Ok(())
            }
            fn json_is_default(&self) -> bool {
                *self == 0
            }
        }
        impl JsonDecode for $t {
            fn json_decode(value: &JsonValue<'_>, _dec: &mut JsonDecoder<'_>) -> EncodingResult<Self> {
                <$t>::try_from(integer(value)?).map_err(|_| invalid("integer out of range"))
            }
        }
    )*};
}

json_integers!(i8, u8, i16, u16, i32, u32);

impl JsonEncode for i64 {
    /// Int64 is a JSON string (Part 6, §5.4.2.3).
    fn json_encode(&self, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {
        enc.write_display(self);
        Ok(())
    }
    fn json_is_default(&self) -> bool {
        *self == 0
    }
}

impl JsonDecode for i64 {
    fn json_decode(value: &JsonValue<'_>, _dec: &mut JsonDecoder<'_>) -> EncodingResult<Self> {
        i64::try_from(integer(value)?).map_err(|_| invalid("integer out of range"))
    }
}

impl JsonEncode for u64 {
    /// UInt64 is a JSON string (Part 6, §5.4.2.3).
    fn json_encode(&self, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {
        enc.write_display(self);
        Ok(())
    }
    fn json_is_default(&self) -> bool {
        *self == 0
    }
}

impl JsonDecode for u64 {
    fn json_decode(value: &JsonValue<'_>, _dec: &mut JsonDecoder<'_>) -> EncodingResult<Self> {
        u64::try_from(integer(value)?).map_err(|_| invalid("integer out of range"))
    }
}

impl JsonEncode for bool {
    fn json_encode(&self, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {
        enc.write_bool(*self);
        Ok(())
    }
    fn json_is_default(&self) -> bool {
        !*self
    }
}

impl JsonDecode for bool {
    fn json_decode(value: &JsonValue<'_>, _dec: &mut JsonDecoder<'_>) -> EncodingResult<Self> {
        match value {
            JsonValue::Bool(b) => Ok(*b),
            _ => Err(invalid("expected a JSON boolean")),
        }
    }
}

fn special_float(s: &str) -> Option<f64> {
    match s {
        "NaN" => Some(f64::NAN),
        "Infinity" => Some(f64::INFINITY),
        "-Infinity" => Some(f64::NEG_INFINITY),
        _ => None,
    }
}

impl JsonEncode for f64 {
    fn json_encode(&self, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {
        enc.write_f64(*self);
        Ok(())
    }
    fn json_is_default(&self) -> bool {
        // +0.0 only: -0.0 and NaN are written
        self.to_bits() == 0
    }
}

impl JsonDecode for f64 {
    fn json_decode(value: &JsonValue<'_>, _dec: &mut JsonDecoder<'_>) -> EncodingResult<Self> {
        if let JsonValue::String(s) = value
            && let Some(v) = special_float(s)
        {
            return Ok(v);
        }
        number_text(value, "expected a JSON number")?
            .parse()
            .map_err(|_| invalid("expected a JSON number"))
    }
}

impl JsonEncode for f32 {
    fn json_encode(&self, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {
        enc.write_f32(*self);
        Ok(())
    }
    fn json_is_default(&self) -> bool {
        self.to_bits() == 0
    }
}

impl JsonDecode for f32 {
    fn json_decode(value: &JsonValue<'_>, _dec: &mut JsonDecoder<'_>) -> EncodingResult<Self> {
        if let JsonValue::String(s) = value {
            match s.as_ref() {
                "NaN" => return Ok(f32::NAN),
                "Infinity" => return Ok(f32::INFINITY),
                "-Infinity" => return Ok(f32::NEG_INFINITY),
                _ => {}
            }
        }
        number_text(value, "expected a JSON number")?
            .parse()
            .map_err(|_| invalid("expected a JSON number"))
    }
}

/// A JSON string with `max_string_length` applied.
fn string_value<'v>(
    value: &'v JsonValue<'_>,
    dec: &JsonDecoder<'_>,
    what: &'static str,
) -> EncodingResult<&'v str> {
    let s = value.as_str().ok_or(invalid("expected a JSON string"))?;
    let limit = dec.options().max_string_length;
    if s.len() > limit {
        return Err(EncodingError::LimitExceeded {
            what,
            length: s.len(),
            limit,
        });
    }
    Ok(s)
}

impl JsonEncode for UaString {
    fn json_encode(&self, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {
        match self.value() {
            None => enc.write_null(),
            Some(s) => enc.write_str(s),
        }
        Ok(())
    }
    fn json_is_default(&self) -> bool {
        self.is_null()
    }
}

impl JsonDecode for UaString {
    fn json_decode(value: &JsonValue<'_>, dec: &mut JsonDecoder<'_>) -> EncodingResult<Self> {
        if value.is_null() {
            return Ok(Self::null());
        }
        string_value(value, dec, "string").map(UaString::from)
    }
}

impl JsonEncode for XmlElement {
    fn json_encode(&self, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {
        self.0.json_encode(enc)
    }
    fn json_is_default(&self) -> bool {
        self.0.is_null()
    }
}

impl JsonDecode for XmlElement {
    fn json_decode(value: &JsonValue<'_>, dec: &mut JsonDecoder<'_>) -> EncodingResult<Self> {
        if value.is_null() {
            return Ok(Self::default());
        }
        string_value(value, dec, "xml element").map(|s| Self(UaString::from(s)))
    }
}

/// Decode base64 text into bytes, bounded by `limit`.
pub(super) fn base64_bytes(s: &str, limit: usize, what: &'static str) -> EncodingResult<Vec<u8>> {
    let estimate = s.len() / 4 * 3;
    if estimate > limit.saturating_add(3) {
        return Err(EncodingError::LimitExceeded {
            what,
            length: estimate,
            limit,
        });
    }
    let bytes = crate::base64::decode(s).ok_or(invalid("invalid base64"))?;
    if bytes.len() > limit {
        return Err(EncodingError::LimitExceeded {
            what,
            length: bytes.len(),
            limit,
        });
    }
    Ok(bytes)
}

impl JsonEncode for ByteString {
    /// Base64 (RFC 4648 with padding); `null` for the null byte string.
    fn json_encode(&self, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {
        match self.value() {
            None => enc.write_null(),
            Some(b) => enc.write_str(&crate::base64::encode(b)),
        }
        Ok(())
    }
    fn json_is_default(&self) -> bool {
        self.is_null()
    }
}

impl JsonDecode for ByteString {
    fn json_decode(value: &JsonValue<'_>, dec: &mut JsonDecoder<'_>) -> EncodingResult<Self> {
        match value {
            JsonValue::Null => Ok(Self::null()),
            JsonValue::String(s) => {
                base64_bytes(s, dec.options().max_byte_string_length, "byte string").map(ByteString::from)
            }
            _ => Err(invalid("expected a base64 JSON string")),
        }
    }
}

impl JsonEncode for DateTime {
    /// ISO 8601 in UTC; the minimum and maximum dates are written as
    /// `0001-01-01T00:00:00Z` and `9999-12-31T23:59:59Z` (Part 6, §5.4.2.6).
    fn json_encode(&self, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {
        if self.ticks() <= 0 {
            enc.write_str("0001-01-01T00:00:00Z");
        } else if self.ticks() >= DateTime::MAX_TICKS {
            enc.write_str("9999-12-31T23:59:59Z");
        } else {
            enc.write_display(self);
        }
        Ok(())
    }
    fn json_is_default(&self) -> bool {
        self.is_null()
    }
}

impl JsonDecode for DateTime {
    fn json_decode(value: &JsonValue<'_>, _dec: &mut JsonDecoder<'_>) -> EncodingResult<Self> {
        match value {
            JsonValue::Null => Ok(Self::MIN),
            JsonValue::String(s) => DateTime::parse_iso8601(s).ok_or(invalid("invalid ISO 8601 date")),
            _ => Err(invalid("expected an ISO 8601 JSON string")),
        }
    }
}

impl JsonEncode for Guid {
    fn json_encode(&self, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {
        enc.write_display(self);
        Ok(())
    }
    fn json_is_default(&self) -> bool {
        self.is_null()
    }
}

impl JsonDecode for Guid {
    fn json_decode(value: &JsonValue<'_>, _dec: &mut JsonDecoder<'_>) -> EncodingResult<Self> {
        match value {
            JsonValue::Null => Ok(Self::NULL),
            JsonValue::String(s) => s.parse().map_err(|_| invalid("invalid Guid")),
            _ => Err(invalid("expected a Guid JSON string")),
        }
    }
}

impl JsonEncode for StatusCode {
    /// Reversible: a number. Other encodings: `{"Code":n,"Symbol":"Bad..."}` (Symbol only in
    /// Verbose and NonReversible, `Code` omitted when 0); NonReversible writes Good as `null`.
    fn json_encode(&self, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {
        let bits = self.bits();
        match enc.encoding() {
            JsonEncoding::Reversible => enc.write_u64(bits.into()),
            JsonEncoding::NonReversible if bits == 0 => enc.write_null(),
            e => {
                enc.begin_object()?;
                if bits != 0 {
                    enc.member("Code", &bits)?;
                    if e != JsonEncoding::Compact
                        && let Some(name) = self.code().name()
                    {
                        enc.member("Symbol", name)?;
                    }
                }
                enc.end_object();
            }
        }
        Ok(())
    }
    fn json_is_default(&self) -> bool {
        self.bits() == 0
    }
}

impl JsonEncode for str {
    fn json_encode(&self, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {
        enc.write_str(self);
        Ok(())
    }
}

impl JsonDecode for StatusCode {
    fn json_decode(value: &JsonValue<'_>, dec: &mut JsonDecoder<'_>) -> EncodingResult<Self> {
        match value {
            JsonValue::Null => Ok(StatusCode::GOOD),
            JsonValue::Number(_) => u32::json_decode(value, dec).map(StatusCode::from_u32),
            JsonValue::String(s) => match StatusCode::from_name(s) {
                Some(c) => Ok(c),
                None => u32::json_decode(value, dec).map(StatusCode::from_u32),
            },
            JsonValue::Object(m) => match member(m, "Code") {
                None | Some(JsonValue::Null) => match member(m, "Symbol").and_then(JsonValue::as_str) {
                    Some(sym) => StatusCode::from_name(sym).ok_or(invalid("unknown StatusCode symbol")),
                    None => Ok(StatusCode::GOOD),
                },
                Some(c) => u32::json_decode(c, dec).map(StatusCode::from_u32),
            },
            _ => Err(invalid("expected a StatusCode")),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// NodeId, ExpandedNodeId
// ---------------------------------------------------------------------------------------------

/// `;` is percent-encoded in the namespace URIs of the 1.05 string forms.
fn encode_uri(uri: &str) -> std::borrow::Cow<'_, str> {
    if uri.contains(';') {
        uri.replace(';', "%3B").into()
    } else {
        uri.into()
    }
}

fn decode_uri(uri: &str) -> std::borrow::Cow<'_, str> {
    if uri.contains("%3B") || uri.contains("%3b") {
        uri.replace("%3B", ";").replace("%3b", ";").into()
    } else {
        uri.into()
    }
}

/// The identifier part of the string form (`i=1`, `s=x`, `g=...`, `b=...`).
fn identifier_text(id: &Identifier) -> String {
    NodeId {
        namespace: 0,
        identifier: id.clone(),
    }
    .to_string()
}

/// The 1.05 string form of a NodeId (Part 6, §5.4.2.10): namespace 0 without prefix, other
/// namespaces as `nsu=<uri>;` when the URI is known, `ns=<index>;` otherwise.
pub(super) fn node_id_string(id: &NodeId, enc: &JsonEncoder<'_>) -> String {
    if id.namespace == 0 {
        return identifier_text(&id.identifier);
    }
    match enc.context().namespace_uri(id.namespace) {
        Some(uri) if uri == OPC_UA_NAMESPACE_URI => identifier_text(&id.identifier),
        Some(uri) => format!("nsu={};{}", encode_uri(uri), identifier_text(&id.identifier)),
        None => id.to_string(),
    }
}

/// Split `nsu=<uri>;<rest>` into (decoded uri, rest).
fn split_nsu(s: &str) -> Option<(std::borrow::Cow<'_, str>, &str)> {
    let r = s.strip_prefix("nsu=")?;
    let (uri, rest) = r.split_once(';')?;
    Some((decode_uri(uri), rest))
}

fn parse_node_id_string(s: &str, dec: &JsonDecoder<'_>) -> EncodingResult<NodeId> {
    if let Some((uri, rest)) = split_nsu(s) {
        return match dec.context().namespace_index(&uri) {
            Some(ns) => {
                let mut id: NodeId = rest.parse().map_err(|_| invalid("invalid NodeId string"))?;
                if id.namespace != 0 {
                    return Err(invalid("invalid NodeId string"));
                }
                id.namespace = ns;
                Ok(id)
            }
            // Part 6 1.05 §5.4.2.10: unknown namespace URI → namespace 0, string identifier
            // holding the whole JSON string
            None => Ok(NodeId::string(0, s)),
        };
    }
    s.parse().map_err(|_| invalid("invalid NodeId string"))
}

/// The 1.04 object form `{"IdType":t,"Id":v,"Namespace":ns}`, without the closing brace.
fn begin_node_id_object(id: &NodeId, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {
    enc.begin_object()?;
    let id_type: u32 = match &id.identifier {
        Identifier::Numeric(_) => 0,
        Identifier::String(_) => 1,
        Identifier::Guid(_) => 2,
        Identifier::ByteString(_) => 3,
    };
    if id_type != 0 {
        enc.member("IdType", &id_type)?;
    }
    match &id.identifier {
        Identifier::Numeric(v) => enc.member("Id", v)?,
        Identifier::String(s) => enc.member("Id", s)?,
        Identifier::Guid(g) => enc.member("Id", g)?,
        Identifier::ByteString(b) => enc.member("Id", b)?,
    }
    Ok(())
}

fn node_id_namespace_member(namespace: u16, enc: &mut JsonEncoder<'_>, uris: bool) -> EncodingResult<()> {
    if namespace == 0 {
        return Ok(());
    }
    let uri = if uris && namespace > 1 && enc.encoding() == JsonEncoding::NonReversible {
        enc.context().namespace_uri(namespace)
    } else {
        None
    };
    match uri {
        Some(u) => enc.member("Namespace", u),
        None => enc.member("Namespace", &namespace),
    }
}

impl JsonEncode for NodeId {
    fn json_encode(&self, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {
        if enc.encoding().is_105() {
            let s = node_id_string(self, enc);
            enc.write_str(&s);
            return Ok(());
        }
        begin_node_id_object(self, enc)?;
        node_id_namespace_member(self.namespace, enc, true)?;
        enc.end_object();
        Ok(())
    }
    fn json_is_default(&self) -> bool {
        *self == NodeId::NULL
    }
}

/// The identifier of the 1.04 object form.
fn identifier_from_object(
    m: &[(std::borrow::Cow<'_, str>, JsonValue<'_>)],
    dec: &mut JsonDecoder<'_>,
) -> EncodingResult<Identifier> {
    let id_type: u32 = dec.field(m, "IdType")?;
    let id = member(m, "Id").unwrap_or(&JsonValue::Null);
    Ok(match id_type {
        0 => Identifier::Numeric(dec.decode(id)?),
        1 => Identifier::String(UaString::json_decode(id, dec)?),
        2 => Identifier::Guid(dec.decode(id)?),
        3 => {
            let s = id
                .as_str()
                .ok_or(invalid("expected a base64 NodeId identifier"))?;
            Identifier::ByteString(ByteString::from(base64_bytes(
                s,
                dec.options().max_string_length,
                "opaque identifier",
            )?))
        }
        _ => return Err(invalid("invalid NodeId IdType")),
    })
}

/// `Namespace` of the 1.04 object form: an index, or a URI (`Err(uri)` when unknown).
fn namespace_from_object(
    m: &[(std::borrow::Cow<'_, str>, JsonValue<'_>)],
    dec: &mut JsonDecoder<'_>,
) -> EncodingResult<Result<u16, String>> {
    match member(m, "Namespace") {
        None | Some(JsonValue::Null) => Ok(Ok(0)),
        Some(JsonValue::String(uri)) => Ok(dec.context().namespace_index(uri).ok_or_else(|| uri.to_string())),
        Some(v) => Ok(Ok(dec.decode(v)?)),
    }
}

impl JsonDecode for NodeId {
    fn json_decode(value: &JsonValue<'_>, dec: &mut JsonDecoder<'_>) -> EncodingResult<Self> {
        match value {
            JsonValue::Null => Ok(NodeId::NULL),
            JsonValue::String(s) => {
                let s = string_value(value, dec, "NodeId").map(|_| s)?;
                parse_node_id_string(s, dec)
            }
            JsonValue::Object(m) => {
                let identifier = identifier_from_object(m, dec)?;
                let namespace =
                    namespace_from_object(m, dec)?.map_err(|_| invalid("unknown namespace URI"))?;
                Ok(NodeId {
                    namespace,
                    identifier,
                })
            }
            _ => Err(invalid("expected a NodeId")),
        }
    }
}

impl JsonEncode for ExpandedNodeId {
    fn json_encode(&self, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {
        if enc.encoding().is_105() {
            let mut s = String::new();
            if self.server_index != 0 {
                match enc.context().server_uri(self.server_index) {
                    Some(u) => s.push_str(&format!("svu={};", encode_uri(u))),
                    None => s.push_str(&format!("svr={};", self.server_index)),
                }
            }
            match self.namespace_uri.value() {
                Some(uri) if uri != OPC_UA_NAMESPACE_URI => {
                    s.push_str(&format!("nsu={};", encode_uri(uri)));
                    s.push_str(&identifier_text(&self.node_id.identifier));
                }
                Some(_) => s.push_str(&identifier_text(&self.node_id.identifier)),
                // the namespace index of a remote node refers to the remote namespace table
                None if self.server_index != 0 => s.push_str(&self.node_id.to_string()),
                None => s.push_str(&node_id_string(&self.node_id, enc)),
            }
            enc.write_str(&s);
            return Ok(());
        }
        begin_node_id_object(&self.node_id, enc)?;
        match self.namespace_uri.value() {
            Some(uri) => enc.member("Namespace", uri)?,
            None => node_id_namespace_member(self.node_id.namespace, enc, self.server_index == 0)?,
        }
        if self.server_index != 0 {
            let uri = if enc.encoding() == JsonEncoding::NonReversible {
                enc.context().server_uri(self.server_index)
            } else {
                None
            };
            match uri {
                Some(u) => enc.member("ServerUri", u)?,
                None => enc.member("ServerUri", &self.server_index)?,
            }
        }
        enc.end_object();
        Ok(())
    }
    fn json_is_default(&self) -> bool {
        *self == ExpandedNodeId::NULL
    }
}

impl JsonDecode for ExpandedNodeId {
    fn json_decode(value: &JsonValue<'_>, dec: &mut JsonDecoder<'_>) -> EncodingResult<Self> {
        match value {
            JsonValue::Null => Ok(ExpandedNodeId::NULL),
            JsonValue::String(s) => {
                let s = string_value(value, dec, "ExpandedNodeId").map(|_| s.as_ref())?;
                let mut rest = s;
                let mut server_index = 0;
                if let Some(r) = rest.strip_prefix("svr=") {
                    let (v, r) = r
                        .split_once(';')
                        .ok_or(invalid("invalid ExpandedNodeId string"))?;
                    server_index = v
                        .parse()
                        .map_err(|_| invalid("invalid ExpandedNodeId server index"))?;
                    rest = r;
                } else if let Some(r) = rest.strip_prefix("svu=") {
                    let (uri, r) = r
                        .split_once(';')
                        .ok_or(invalid("invalid ExpandedNodeId string"))?;
                    server_index = dec
                        .context()
                        .server_index(&decode_uri(uri))
                        .ok_or(invalid("unknown server URI"))?;
                    rest = r;
                }
                if let Some((uri, id)) = split_nsu(rest) {
                    let node: NodeId = id.parse().map_err(|_| invalid("invalid ExpandedNodeId string"))?;
                    let known = if server_index == 0 {
                        dec.context().namespace_index(&uri)
                    } else {
                        None
                    };
                    return Ok(match known {
                        Some(ns) => ExpandedNodeId {
                            node_id: NodeId {
                                namespace: ns,
                                identifier: node.identifier,
                            },
                            namespace_uri: UaString::null(),
                            server_index,
                        },
                        None => ExpandedNodeId {
                            node_id: node,
                            namespace_uri: UaString::from(uri.as_ref()),
                            server_index,
                        },
                    });
                }
                let node_id: NodeId = rest
                    .parse()
                    .map_err(|_| invalid("invalid ExpandedNodeId string"))?;
                Ok(ExpandedNodeId {
                    node_id,
                    namespace_uri: UaString::null(),
                    server_index,
                })
            }
            JsonValue::Object(m) => {
                let identifier = identifier_from_object(m, dec)?;
                let server_index = match member(m, "ServerUri") {
                    None | Some(JsonValue::Null) => 0,
                    Some(JsonValue::String(uri)) => dec
                        .context()
                        .server_index(uri)
                        .ok_or(invalid("unknown server URI"))?,
                    Some(v) => dec.decode(v)?,
                };
                let (namespace, namespace_uri) = match namespace_from_object(m, dec)? {
                    Ok(ns) => (ns, UaString::null()),
                    Err(uri) => (0, UaString::from(uri)),
                };
                Ok(ExpandedNodeId {
                    node_id: NodeId {
                        namespace,
                        identifier,
                    },
                    namespace_uri,
                    server_index,
                })
            }
            _ => Err(invalid("expected an ExpandedNodeId")),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// QualifiedName, LocalizedText
// ---------------------------------------------------------------------------------------------

impl JsonEncode for QualifiedName {
    /// 1.05: `"Name"`, `"nsu=<uri>;Name"` or `"<index>:Name"`; 1.04: `{"Name":..,"Uri":..}`.
    fn json_encode(&self, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {
        let name = self.name.as_str();
        let ns = self.namespace_index;
        if enc.encoding().is_105() {
            let s = if ns == 0 {
                // A name that itself looks like a prefixed one ("5:Pump") needs the explicit index.
                let ambiguous = match split_nsu(name) {
                    Some((uri, _)) => enc.context().namespace_index(&uri).is_some(),
                    None => name.parse::<QualifiedName>().ok().as_ref() != Some(self),
                };
                if ambiguous && !name.is_empty() {
                    format!("0:{name}")
                } else {
                    name.to_owned()
                }
            } else {
                match enc.context().namespace_uri(ns) {
                    Some(uri) if uri != OPC_UA_NAMESPACE_URI => format!("nsu={};{name}", encode_uri(uri)),
                    _ => format!("{ns}:{name}"),
                }
            };
            enc.write_str(&s);
            return Ok(());
        }
        enc.begin_object()?;
        enc.member("Name", name)?;
        if ns != 0 {
            let uri = if ns > 1 && enc.encoding() == JsonEncoding::NonReversible {
                enc.context().namespace_uri(ns)
            } else {
                None
            };
            match uri {
                Some(u) => enc.member("Uri", u)?,
                None => enc.member("Uri", &ns)?,
            }
        }
        enc.end_object();
        Ok(())
    }
    fn json_is_default(&self) -> bool {
        self.namespace_index == 0 && self.name.is_empty()
    }
}

impl JsonDecode for QualifiedName {
    fn json_decode(value: &JsonValue<'_>, dec: &mut JsonDecoder<'_>) -> EncodingResult<Self> {
        match value {
            JsonValue::Null => Ok(QualifiedName::null()),
            JsonValue::String(s) => {
                let s = string_value(value, dec, "QualifiedName").map(|_| s.as_ref())?;
                if s.is_empty() {
                    return Ok(QualifiedName::null());
                }
                if let Some((uri, name)) = split_nsu(s) {
                    return Ok(match dec.context().namespace_index(&uri) {
                        Some(ns) => QualifiedName::new(ns, name),
                        None => QualifiedName::new(0, s),
                    });
                }
                s.parse().map_err(|_| invalid("invalid QualifiedName"))
            }
            JsonValue::Object(m) => {
                let name: UaString = dec.field(m, "Name")?;
                let name = if name.is_empty() { UaString::null() } else { name };
                let namespace_index = match member(m, "Uri") {
                    None | Some(JsonValue::Null) => 0,
                    Some(JsonValue::String(uri)) => dec
                        .context()
                        .namespace_index(uri)
                        .ok_or(invalid("unknown namespace URI"))?,
                    Some(v) => dec.decode(v)?,
                };
                Ok(QualifiedName {
                    namespace_index,
                    name,
                })
            }
            _ => Err(invalid("expected a QualifiedName")),
        }
    }
}

impl JsonEncode for LocalizedText {
    /// `{"Locale":..,"Text":..}` (NonReversible: the text only); `null` when both are null.
    fn json_encode(&self, enc: &mut JsonEncoder<'_>) -> EncodingResult<()> {
        if self.locale.is_null() && self.text.is_null() {
            enc.write_null();
            return Ok(());
        }
        if enc.encoding() == JsonEncoding::NonReversible {
            return self.text.json_encode(enc);
        }
        enc.begin_object()?;
        if !self.locale.is_null() {
            enc.member("Locale", &self.locale)?;
        }
        if !self.text.is_null() {
            enc.member("Text", &self.text)?;
        }
        enc.end_object();
        Ok(())
    }
    fn json_is_default(&self) -> bool {
        self.locale.is_null() && self.text.is_null()
    }
}

impl JsonDecode for LocalizedText {
    fn json_decode(value: &JsonValue<'_>, dec: &mut JsonDecoder<'_>) -> EncodingResult<Self> {
        match value {
            JsonValue::Null => Ok(LocalizedText::null()),
            JsonValue::String(_) => Ok(LocalizedText::text(UaString::json_decode(value, dec)?)),
            JsonValue::Object(m) => Ok(LocalizedText {
                locale: dec.field(m, "Locale")?,
                text: dec.field(m, "Text")?,
            }),
            _ => Err(invalid("expected a LocalizedText")),
        }
    }
}
