//! `DataValue` built-in type (Part 6, §5.2.2.17). Port of node-opcua `node-opcua-data-value`.

use bytes::BufMut;

use crate::encoding::{BinaryDecode, BinaryEncode, Decoder, EncodingError, EncodingResult, write_bytes};
use crate::{DateTime, StatusCode, Variant};

/// A value with its status and timestamps, as returned by Read and in data change
/// notifications.
///
/// Every field is optional; absent fields are not encoded (mask byte). An absent status
/// means Good.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DataValue {
    /// The value.
    pub value: Option<Variant>,
    /// The status (`None` = Good).
    pub status: Option<StatusCode>,
    /// Source timestamp.
    pub source_timestamp: Option<DateTime>,
    /// Source timestamp sub-millisecond part, in 10 ps units (0..=9999).
    pub source_picoseconds: Option<u16>,
    /// Server timestamp.
    pub server_timestamp: Option<DateTime>,
    /// Server timestamp sub-millisecond part, in 10 ps units (0..=9999).
    pub server_picoseconds: Option<u16>,
}

const HAS_VALUE: u8 = 0x01;
const HAS_STATUS: u8 = 0x02;
const HAS_SOURCE_TIMESTAMP: u8 = 0x04;
const HAS_SERVER_TIMESTAMP: u8 = 0x08;
const HAS_SOURCE_PICOSECONDS: u8 = 0x10;
const HAS_SERVER_PICOSECONDS: u8 = 0x20;

impl DataValue {
    /// A data value holding only `value`.
    pub fn new(value: impl Into<Variant>) -> Self {
        Self {
            value: Some(value.into()),
            ..Self::default()
        }
    }

    /// A data value holding `value` with source and server timestamps set to now.
    pub fn new_now(value: impl Into<Variant>) -> Self {
        let now = DateTime::now();
        Self {
            value: Some(value.into()),
            source_timestamp: Some(now),
            server_timestamp: Some(now),
            ..Self::default()
        }
    }

    /// A data value holding only a (bad) status, e.g. for a failed read.
    pub fn from_status(status: StatusCode) -> Self {
        Self {
            status: Some(status),
            ..Self::default()
        }
    }

    /// Set the status.
    pub fn with_status(mut self, status: StatusCode) -> Self {
        self.status = Some(status);
        self
    }

    /// Set the source timestamp.
    pub fn with_source_timestamp(mut self, t: DateTime) -> Self {
        self.source_timestamp = Some(t);
        self
    }

    /// Set the server timestamp.
    pub fn with_server_timestamp(mut self, t: DateTime) -> Self {
        self.server_timestamp = Some(t);
        self
    }

    /// The status, Good when absent.
    pub fn status(&self) -> StatusCode {
        self.status.unwrap_or(StatusCode::GOOD)
    }

    fn mask(&self) -> u8 {
        let mut m = 0;
        if self.value.is_some() {
            m |= HAS_VALUE;
        }
        if self.status.is_some() {
            m |= HAS_STATUS;
        }
        if self.source_timestamp.is_some() {
            m |= HAS_SOURCE_TIMESTAMP;
        }
        if self.server_timestamp.is_some() {
            m |= HAS_SERVER_TIMESTAMP;
        }
        if self.source_picoseconds.is_some() {
            m |= HAS_SOURCE_PICOSECONDS;
        }
        if self.server_picoseconds.is_some() {
            m |= HAS_SERVER_PICOSECONDS;
        }
        m
    }

    fn decode_body(dec: &mut Decoder<'_>) -> EncodingResult<Self> {
        let m = dec.read_u8()?;
        if m & 0xC0 != 0 {
            return Err(EncodingError::InvalidData("reserved DataValue mask bits"));
        }
        // encoding order: value, status, source ts, source ps, server ts, server ps
        let value = if m & HAS_VALUE != 0 {
            Some(Variant::decode(dec)?)
        } else {
            None
        };
        let status = if m & HAS_STATUS != 0 {
            Some(StatusCode::decode(dec)?)
        } else {
            None
        };
        let source_timestamp = if m & HAS_SOURCE_TIMESTAMP != 0 {
            Some(DateTime::decode(dec)?)
        } else {
            None
        };
        let source_picoseconds = if m & HAS_SOURCE_PICOSECONDS != 0 {
            Some(u16::decode(dec)?)
        } else {
            None
        };
        let server_timestamp = if m & HAS_SERVER_TIMESTAMP != 0 {
            Some(DateTime::decode(dec)?)
        } else {
            None
        };
        let server_picoseconds = if m & HAS_SERVER_PICOSECONDS != 0 {
            Some(u16::decode(dec)?)
        } else {
            None
        };
        Ok(Self {
            value,
            status,
            source_timestamp,
            source_picoseconds,
            server_timestamp,
            server_picoseconds,
        })
    }
}

impl From<Variant> for DataValue {
    fn from(v: Variant) -> Self {
        Self::new(v)
    }
}

impl BinaryEncode for DataValue {
    fn byte_len(&self) -> usize {
        1 + self
            .value
            .as_ref()
            .map_or(0, |v| crate::encoding::nested_byte_len(|| v.byte_len()))
            + self.status.map_or(0, |_| 4)
            + self.source_timestamp.map_or(0, |_| 8)
            + self.source_picoseconds.map_or(0, |_| 2)
            + self.server_timestamp.map_or(0, |_| 8)
            + self.server_picoseconds.map_or(0, |_| 2)
    }

    fn encode<B: BufMut + ?Sized>(&self, buf: &mut B) -> EncodingResult<()> {
        write_bytes(buf, &[self.mask()])?;
        if let Some(v) = &self.value {
            let _depth = crate::encoding::EncodeDepthGuard::enter()?;
            v.encode(buf)?;
        }
        if let Some(v) = &self.status {
            v.encode(buf)?;
        }
        if let Some(v) = &self.source_timestamp {
            v.encode(buf)?;
        }
        if let Some(v) = &self.source_picoseconds {
            v.encode(buf)?;
        }
        if let Some(v) = &self.server_timestamp {
            v.encode(buf)?;
        }
        if let Some(v) = &self.server_picoseconds {
            v.encode(buf)?;
        }
        Ok(())
    }
}

impl BinaryDecode for DataValue {
    fn decode(dec: &mut Decoder<'_>) -> EncodingResult<Self> {
        dec.with_nested(Self::decode_body)
    }
}
