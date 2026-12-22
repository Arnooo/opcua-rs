//! `Guid` built-in type (Part 6, §5.2.2.6). Port of node-opcua `node-opcua-guid`.

use std::fmt;
use std::str::FromStr;

use bytes::BufMut;

use crate::encoding::{BinaryDecode, BinaryEncode, Decoder, EncodingResult, write_bytes};
use crate::node_id::ParseError;

/// A 128-bit globally unique identifier.
///
/// The binary encoding is mixed-endian: `data1`, `data2` and `data3` are little-endian,
/// `data4` is written as is. The textual form is
/// `72962B91-FA75-4AE6-8D28-B404DC7DAF63` (printed upper case, parsed in any case, with or
/// without surrounding braces).
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Guid {
    /// First 4 bytes.
    pub data1: u32,
    /// Next 2 bytes.
    pub data2: u16,
    /// Next 2 bytes.
    pub data3: u16,
    /// Last 8 bytes.
    pub data4: [u8; 8],
}

impl Guid {
    /// The all-zero Guid.
    pub const NULL: Guid = Guid {
        data1: 0,
        data2: 0,
        data3: 0,
        data4: [0; 8],
    };

    /// `true` for the all-zero Guid.
    pub fn is_null(&self) -> bool {
        *self == Self::NULL
    }

    /// Build from the 16 bytes in textual (big-endian, RFC 4122) order.
    pub fn from_bytes(b: [u8; 16]) -> Self {
        let [a0, a1, a2, a3, b0, b1, c0, c1, d0, d1, d2, d3, d4, d5, d6, d7] = b;
        Self {
            data1: u32::from_be_bytes([a0, a1, a2, a3]),
            data2: u16::from_be_bytes([b0, b1]),
            data3: u16::from_be_bytes([c0, c1]),
            data4: [d0, d1, d2, d3, d4, d5, d6, d7],
        }
    }

    /// The 16 bytes in textual (big-endian, RFC 4122) order.
    pub fn to_bytes(&self) -> [u8; 16] {
        let [a0, a1, a2, a3] = self.data1.to_be_bytes();
        let [b0, b1] = self.data2.to_be_bytes();
        let [c0, c1] = self.data3.to_be_bytes();
        let [d0, d1, d2, d3, d4, d5, d6, d7] = self.data4;
        [a0, a1, a2, a3, b0, b1, c0, c1, d0, d1, d2, d3, d4, d5, d6, d7]
    }

    /// The 16 bytes in OPC UA binary (mixed-endian) order.
    pub fn to_binary(&self) -> [u8; 16] {
        let [a0, a1, a2, a3] = self.data1.to_le_bytes();
        let [b0, b1] = self.data2.to_le_bytes();
        let [c0, c1] = self.data3.to_le_bytes();
        let [d0, d1, d2, d3, d4, d5, d6, d7] = self.data4;
        [a0, a1, a2, a3, b0, b1, c0, c1, d0, d1, d2, d3, d4, d5, d6, d7]
    }

    /// Build from 16 bytes in OPC UA binary (mixed-endian) order.
    pub fn from_binary(b: [u8; 16]) -> Self {
        let [a0, a1, a2, a3, b0, b1, c0, c1, d0, d1, d2, d3, d4, d5, d6, d7] = b;
        Self {
            data1: u32::from_le_bytes([a0, a1, a2, a3]),
            data2: u16::from_le_bytes([b0, b1]),
            data3: u16::from_le_bytes([c0, c1]),
            data4: [d0, d1, d2, d3, d4, d5, d6, d7],
        }
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let d = &self.data4;
        write!(
            f,
            "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-",
            self.data1, self.data2, self.data3, d[0], d[1]
        )?;
        for b in &d[2..] {
            write!(f, "{b:02X}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Guid({self})")
    }
}

impl FromStr for Guid {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.strip_prefix('{').and_then(|s| s.strip_suffix('}')).unwrap_or(s);
        let bytes = s.as_bytes();
        if bytes.len() != 36 {
            return Err(ParseError::InvalidGuid);
        }
        let mut out = [0u8; 16];
        let mut n = 0usize;
        let mut hi: Option<u8> = None;
        for (i, &c) in bytes.iter().enumerate() {
            if matches!(i, 8 | 13 | 18 | 23) {
                if c != b'-' {
                    return Err(ParseError::InvalidGuid);
                }
                continue;
            }
            let v = (c as char).to_digit(16).ok_or(ParseError::InvalidGuid)?;
            let v = u8::try_from(v).map_err(|_| ParseError::InvalidGuid)?;
            match hi.take() {
                None => hi = Some(v),
                Some(h) => {
                    let slot = out.get_mut(n).ok_or(ParseError::InvalidGuid)?;
                    *slot = (h << 4) | v;
                    n += 1;
                }
            }
        }
        if n != 16 {
            return Err(ParseError::InvalidGuid);
        }
        Ok(Self::from_bytes(out))
    }
}

impl BinaryEncode for Guid {
    fn byte_len(&self) -> usize {
        16
    }
    fn encode<B: BufMut + ?Sized>(&self, buf: &mut B) -> EncodingResult<()> {
        write_bytes(buf, &self.to_binary())
    }
}

impl BinaryDecode for Guid {
    fn decode(dec: &mut Decoder<'_>) -> EncodingResult<Self> {
        Ok(Self::from_binary(dec.read_array()?))
    }
}
