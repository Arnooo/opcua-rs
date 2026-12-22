//! `String`, `ByteString` and `XmlElement` built-in types (Part 6, §5.2.2.4, §5.2.2.7, §5.2.2.8).

use std::fmt;

use bytes::BufMut;

use crate::encoding::{
    BinaryDecode, BinaryEncode, Decoder, EncodingError, EncodingResult, write_bytes, write_length,
};

/// An OPC UA `String`: UTF-8 text that may be null.
///
/// Null (encoded as length -1) and empty (length 0) are distinct values and are preserved
/// by the codec. Most accessors treat null as the empty string.
#[derive(Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UaString(Option<String>);

impl UaString {
    /// The null string.
    pub const fn null() -> Self {
        Self(None)
    }

    /// A non-null string.
    pub fn new(s: impl Into<String>) -> Self {
        Self(Some(s.into()))
    }

    /// `true` for the null string.
    pub fn is_null(&self) -> bool {
        self.0.is_none()
    }

    /// `true` for the null string or an empty string.
    pub fn is_empty(&self) -> bool {
        self.0.as_deref().is_none_or(str::is_empty)
    }

    /// The text, `""` when null.
    pub fn as_str(&self) -> &str {
        self.0.as_deref().unwrap_or("")
    }

    /// The text, `None` when null.
    pub fn value(&self) -> Option<&str> {
        self.0.as_deref()
    }

    /// Take the inner value.
    pub fn into_inner(self) -> Option<String> {
        self.0
    }

    /// Length in bytes (0 when null).
    pub fn len(&self) -> usize {
        self.0.as_ref().map_or(0, String::len)
    }

    pub(crate) fn decode_with_limit(
        dec: &mut Decoder<'_>,
        what: &'static str,
        limit: usize,
    ) -> EncodingResult<Self> {
        match dec.read_length(what, limit)? {
            None => Ok(Self(None)),
            Some(n) => {
                let bytes = dec.read_bytes(n)?;
                let s = std::str::from_utf8(bytes).map_err(|_| EncodingError::InvalidUtf8)?;
                Ok(Self(Some(s.to_owned())))
            }
        }
    }
}

impl fmt::Debug for UaString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            None => f.write_str("null"),
            Some(s) => fmt::Debug::fmt(s, f),
        }
    }
}

impl fmt::Display for UaString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<&str> for UaString {
    fn from(s: &str) -> Self {
        Self(Some(s.to_owned()))
    }
}

impl From<String> for UaString {
    fn from(s: String) -> Self {
        Self(Some(s))
    }
}

impl From<&String> for UaString {
    fn from(s: &String) -> Self {
        Self(Some(s.clone()))
    }
}

impl From<Option<String>> for UaString {
    fn from(s: Option<String>) -> Self {
        Self(s)
    }
}

impl From<UaString> for Option<String> {
    fn from(s: UaString) -> Self {
        s.0
    }
}

impl PartialEq<str> for UaString {
    fn eq(&self, other: &str) -> bool {
        self.0.as_deref() == Some(other)
    }
}

impl PartialEq<&str> for UaString {
    fn eq(&self, other: &&str) -> bool {
        self.0.as_deref() == Some(*other)
    }
}

impl AsRef<str> for UaString {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl BinaryEncode for UaString {
    fn byte_len(&self) -> usize {
        4 + self.len()
    }
    fn encode<B: BufMut + ?Sized>(&self, buf: &mut B) -> EncodingResult<()> {
        match &self.0 {
            None => write_length(buf, None),
            Some(s) => {
                write_length(buf, Some(s.len()))?;
                write_bytes(buf, s.as_bytes())
            }
        }
    }
}

impl BinaryDecode for UaString {
    fn decode(dec: &mut Decoder<'_>) -> EncodingResult<Self> {
        let limit = dec.options().max_string_length;
        Self::decode_with_limit(dec, "string", limit)
    }
}

/// An OPC UA `ByteString`: opaque bytes that may be null.
#[derive(Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ByteString(Option<Vec<u8>>);

impl ByteString {
    /// The null byte string.
    pub const fn null() -> Self {
        Self(None)
    }

    /// A non-null byte string.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(Some(bytes.into()))
    }

    /// `true` for the null byte string.
    pub fn is_null(&self) -> bool {
        self.0.is_none()
    }

    /// `true` for null or empty.
    pub fn is_empty(&self) -> bool {
        self.0.as_ref().is_none_or(Vec::is_empty)
    }

    /// Length in bytes (0 when null).
    pub fn len(&self) -> usize {
        self.0.as_ref().map_or(0, Vec::len)
    }

    /// The bytes, empty when null.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_deref().unwrap_or(&[])
    }

    /// The bytes, `None` when null.
    pub fn value(&self) -> Option<&[u8]> {
        self.0.as_deref()
    }

    /// Take the inner value.
    pub fn into_inner(self) -> Option<Vec<u8>> {
        self.0
    }

    pub(crate) fn decode_with_limit(dec: &mut Decoder<'_>, limit: usize) -> EncodingResult<Self> {
        match dec.read_length("byte string", limit)? {
            None => Ok(Self(None)),
            Some(n) => Ok(Self(Some(dec.read_bytes(n)?.to_vec()))),
        }
    }
}

impl fmt::Debug for ByteString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            None => f.write_str("null"),
            Some(b) => {
                f.write_str("0x")?;
                for x in b.iter().take(64) {
                    write!(f, "{x:02x}")?;
                }
                if b.len() > 64 {
                    write!(f, "...({} bytes)", b.len())?;
                }
                Ok(())
            }
        }
    }
}

impl From<Vec<u8>> for ByteString {
    fn from(v: Vec<u8>) -> Self {
        Self(Some(v))
    }
}

impl From<&[u8]> for ByteString {
    fn from(v: &[u8]) -> Self {
        Self(Some(v.to_vec()))
    }
}

impl<const N: usize> From<[u8; N]> for ByteString {
    fn from(v: [u8; N]) -> Self {
        Self(Some(v.to_vec()))
    }
}

impl From<Option<Vec<u8>>> for ByteString {
    fn from(v: Option<Vec<u8>>) -> Self {
        Self(v)
    }
}

impl AsRef<[u8]> for ByteString {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl BinaryEncode for ByteString {
    fn byte_len(&self) -> usize {
        4 + self.len()
    }
    fn encode<B: BufMut + ?Sized>(&self, buf: &mut B) -> EncodingResult<()> {
        match &self.0 {
            None => write_length(buf, None),
            Some(b) => {
                write_length(buf, Some(b.len()))?;
                write_bytes(buf, b)
            }
        }
    }
}

impl BinaryDecode for ByteString {
    fn decode(dec: &mut Decoder<'_>) -> EncodingResult<Self> {
        let limit = dec.options().max_byte_string_length;
        Self::decode_with_limit(dec, limit)
    }
}

/// An OPC UA `XmlElement`: an XML fragment encoded as a UTF-8 string.
///
/// Its length is limited by `max_byte_string_length`. The content is not parsed.
#[derive(Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct XmlElement(pub UaString);

impl XmlElement {
    /// Wrap an XML fragment.
    pub fn new(xml: impl Into<String>) -> Self {
        Self(UaString::new(xml))
    }

    /// The XML text (`""` when null).
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for XmlElement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "XmlElement({:?})", self.0)
    }
}

impl From<&str> for XmlElement {
    fn from(s: &str) -> Self {
        Self(s.into())
    }
}

impl BinaryEncode for XmlElement {
    fn byte_len(&self) -> usize {
        self.0.byte_len()
    }
    fn encode<B: BufMut + ?Sized>(&self, buf: &mut B) -> EncodingResult<()> {
        self.0.encode(buf)
    }
}

impl BinaryDecode for XmlElement {
    fn decode(dec: &mut Decoder<'_>) -> EncodingResult<Self> {
        let limit = dec.options().max_byte_string_length;
        UaString::decode_with_limit(dec, "xml element", limit).map(Self)
    }
}
