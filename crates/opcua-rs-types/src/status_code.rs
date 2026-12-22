//! `StatusCode` built-in type (Part 4 §7.39, Part 6 §5.2.2.11). Port of node-opcua
//! `node-opcua-status-code`.
//!
//! The named constants (`StatusCode::GOOD`, `StatusCode::BAD_NODE_ID_UNKNOWN`...) are
//! generated from `schemas/StatusCode.csv`.

use std::fmt;

use bytes::BufMut;

use crate::encoding::{BinaryDecode, BinaryEncode, Decoder, EncodingResult};
use crate::generated::status_codes::STATUS_CODES;

/// A 32-bit OPC UA status code.
///
/// The top two bits give the severity (`00` good, `01` uncertain, `10`/`11` bad), bits
/// 16..29 the sub-code and the low 16 bits are info bits (see Part 4 §7.39).
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StatusCode(u32);

impl StatusCode {
    /// Mask of the code part (severity + sub-code).
    pub const CODE_MASK: u32 = 0xFFFF_0000;
    /// Mask of the info bits.
    pub const INFO_BITS_MASK: u32 = 0x0000_FFFF;

    /// Build from the raw value.
    pub const fn from_u32(v: u32) -> Self {
        Self(v)
    }

    /// The raw value.
    pub const fn bits(&self) -> u32 {
        self.0
    }

    /// The code without info bits.
    pub const fn code(&self) -> StatusCode {
        Self(self.0 & Self::CODE_MASK)
    }

    /// The info bits (low 16 bits).
    pub const fn info_bits(&self) -> u16 {
        // lossless: masked to 16 bits
        #[allow(clippy::cast_possible_truncation)]
        let v = (self.0 & Self::INFO_BITS_MASK) as u16;
        v
    }

    /// A copy with the given info bits.
    pub const fn with_info_bits(&self, bits: u16) -> Self {
        Self((self.0 & Self::CODE_MASK) | bits as u32)
    }

    /// Severity Good (top two bits `00`).
    pub const fn is_good(&self) -> bool {
        self.0 & 0xC000_0000 == 0
    }

    /// Severity Uncertain (top two bits `01`).
    pub const fn is_uncertain(&self) -> bool {
        self.0 & 0xC000_0000 == 0x4000_0000
    }

    /// Severity Bad (top bit set).
    pub const fn is_bad(&self) -> bool {
        self.0 & 0x8000_0000 != 0
    }

    /// `true` unless the severity is Good.
    pub const fn is_not_good(&self) -> bool {
        !self.is_good()
    }

    fn entry(&self) -> Option<&'static (u32, &'static str, &'static str)> {
        let code = self.0 & Self::CODE_MASK;
        STATUS_CODES
            .binary_search_by_key(&code, |e| e.0)
            .ok()
            .and_then(|i| STATUS_CODES.get(i))
    }

    /// The symbolic name (`"BadNodeIdUnknown"`), ignoring info bits.
    pub fn name(&self) -> Option<&'static str> {
        self.entry().map(|e| e.1)
    }

    /// The description from the specification.
    pub fn description(&self) -> Option<&'static str> {
        self.entry().map(|e| e.2)
    }

    /// Look up a status code by its symbolic name (`"BadNodeIdUnknown"`).
    pub fn from_name(name: &str) -> Option<StatusCode> {
        STATUS_CODES.iter().find(|e| e.1 == name).map(|e| StatusCode(e.0))
    }

    /// `Ok(())` when good, `Err(self)` otherwise; handy with `?`.
    pub fn ok(self) -> Result<(), StatusCode> {
        if self.is_good() { Ok(()) } else { Err(self) }
    }
}

impl fmt::Display for StatusCode {
    /// `BadNodeIdUnknown (0x80340000)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(n) => write!(f, "{n} (0x{:08X})", self.0),
            None => write!(f, "0x{:08X}", self.0),
        }
    }
}

impl fmt::Debug for StatusCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StatusCode({self})")
    }
}

impl std::error::Error for StatusCode {}

impl From<u32> for StatusCode {
    fn from(v: u32) -> Self {
        Self(v)
    }
}

impl From<StatusCode> for u32 {
    fn from(v: StatusCode) -> Self {
        v.0
    }
}

impl BinaryEncode for StatusCode {
    fn byte_len(&self) -> usize {
        4
    }
    fn encode<B: BufMut + ?Sized>(&self, buf: &mut B) -> EncodingResult<()> {
        self.0.encode(buf)
    }
}

impl BinaryDecode for StatusCode {
    fn decode(dec: &mut Decoder<'_>) -> EncodingResult<Self> {
        Ok(Self(dec.read_u32()?))
    }
}
