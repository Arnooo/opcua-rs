//! `QualifiedName` and `LocalizedText` (Part 6, §5.2.2.13-14). Port of node-opcua
//! `node-opcua-data-model` (qualified_name, localized_text).

use std::fmt;
use std::str::FromStr;

use bytes::BufMut;

use crate::UaString;
use crate::encoding::{BinaryDecode, BinaryEncode, Decoder, EncodingError, EncodingResult, write_bytes};
use crate::node_id::ParseError;

/// A name qualified by a namespace index, e.g. a browse name.
///
/// Textual form (node-opcua `stringToQualifiedName`): `"1:Temperature"`, or `"Name"` for
/// namespace 0.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct QualifiedName {
    /// Namespace index.
    pub namespace_index: u16,
    /// Name.
    pub name: UaString,
}

impl QualifiedName {
    /// Build a qualified name.
    pub fn new(namespace_index: u16, name: impl Into<UaString>) -> Self {
        Self {
            namespace_index,
            name: name.into(),
        }
    }

    /// The null qualified name (namespace 0, null name).
    pub const fn null() -> Self {
        Self {
            namespace_index: 0,
            name: UaString::null(),
        }
    }

    /// `true` when the name is null or empty.
    pub fn is_null(&self) -> bool {
        self.namespace_index == 0 && self.name.is_empty()
    }
}

impl From<&str> for QualifiedName {
    /// Parses `"ns:name"`; anything that is not prefixed by a valid index is a namespace 0
    /// name.
    fn from(s: &str) -> Self {
        s.parse().unwrap_or_else(|_| Self::new(0, s))
    }
}

impl FromStr for QualifiedName {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.split_once(':') {
            Some((ns, name)) if !ns.is_empty() && ns.bytes().all(|b| b.is_ascii_digit()) => {
                let ns = ns.parse().map_err(|_| ParseError::InvalidNamespace)?;
                Ok(Self::new(ns, name))
            }
            _ => Ok(Self::new(0, s)),
        }
    }
}

impl fmt::Display for QualifiedName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.namespace_index != 0 {
            write!(f, "{}:{}", self.namespace_index, self.name)
        } else {
            write!(f, "{}", self.name)
        }
    }
}

impl BinaryEncode for QualifiedName {
    fn byte_len(&self) -> usize {
        2 + self.name.byte_len()
    }
    fn encode<B: BufMut + ?Sized>(&self, buf: &mut B) -> EncodingResult<()> {
        self.namespace_index.encode(buf)?;
        self.name.encode(buf)
    }
}

impl BinaryDecode for QualifiedName {
    fn decode(dec: &mut Decoder<'_>) -> EncodingResult<Self> {
        Ok(Self {
            namespace_index: u16::decode(dec)?,
            name: UaString::decode(dec)?,
        })
    }
}

/// Human readable text with an optional locale.
///
/// Fields that are null are omitted from the encoding (mask bits 0x01 locale, 0x02 text).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LocalizedText {
    /// Locale id such as `"en-US"` (null when unspecified).
    pub locale: UaString,
    /// The text.
    pub text: UaString,
}

impl LocalizedText {
    /// Build with a locale and a text.
    pub fn new(locale: impl Into<UaString>, text: impl Into<UaString>) -> Self {
        Self {
            locale: locale.into(),
            text: text.into(),
        }
    }

    /// A text without locale.
    pub fn text(text: impl Into<UaString>) -> Self {
        Self {
            locale: UaString::null(),
            text: text.into(),
        }
    }

    /// The null localized text.
    pub const fn null() -> Self {
        Self {
            locale: UaString::null(),
            text: UaString::null(),
        }
    }
}

impl From<&str> for LocalizedText {
    fn from(s: &str) -> Self {
        Self::text(s)
    }
}

impl From<String> for LocalizedText {
    fn from(s: String) -> Self {
        Self::text(s)
    }
}

impl fmt::Display for LocalizedText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.text)
    }
}

const LT_LOCALE: u8 = 0x01;
const LT_TEXT: u8 = 0x02;

impl BinaryEncode for LocalizedText {
    fn byte_len(&self) -> usize {
        let mut n = 1;
        if !self.locale.is_null() {
            n += self.locale.byte_len();
        }
        if !self.text.is_null() {
            n += self.text.byte_len();
        }
        n
    }
    fn encode<B: BufMut + ?Sized>(&self, buf: &mut B) -> EncodingResult<()> {
        let mut mask = 0;
        if !self.locale.is_null() {
            mask |= LT_LOCALE;
        }
        if !self.text.is_null() {
            mask |= LT_TEXT;
        }
        write_bytes(buf, &[mask])?;
        if !self.locale.is_null() {
            self.locale.encode(buf)?;
        }
        if !self.text.is_null() {
            self.text.encode(buf)?;
        }
        Ok(())
    }
}

impl BinaryDecode for LocalizedText {
    fn decode(dec: &mut Decoder<'_>) -> EncodingResult<Self> {
        let mask = dec.read_u8()?;
        if mask & !(LT_LOCALE | LT_TEXT) != 0 {
            return Err(EncodingError::InvalidData("reserved LocalizedText mask bits"));
        }
        let locale = if mask & LT_LOCALE != 0 {
            UaString::decode(dec)?
        } else {
            UaString::null()
        };
        let text = if mask & LT_TEXT != 0 {
            UaString::decode(dec)?
        } else {
            UaString::null()
        };
        Ok(Self { locale, text })
    }
}
