//! `DiagnosticInfo` built-in type (Part 6, §5.2.2.12).

use bytes::BufMut;

use crate::encoding::{BinaryDecode, BinaryEncode, Decoder, EncodingError, EncodingResult, write_bytes};
use crate::{StatusCode, UaString};

/// Vendor-specific diagnostic information attached to a status code.
///
/// The `i32` fields are indexes into the string table of the response header. Absent
/// fields are `None`. Decoding is depth-limited (`max_recursion_depth`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct DiagnosticInfo {
    /// Index of the symbolic id in the string table.
    pub symbolic_id: Option<i32>,
    /// Index of the namespace URI in the string table.
    pub namespace_uri: Option<i32>,
    /// Index of the locale in the string table.
    pub locale: Option<i32>,
    /// Index of the localized text in the string table.
    pub localized_text: Option<i32>,
    /// Additional vendor-specific information.
    pub additional_info: Option<UaString>,
    /// Status code of an inner operation.
    pub inner_status_code: Option<StatusCode>,
    /// Diagnostics of an inner operation.
    pub inner_diagnostic_info: Option<Box<DiagnosticInfo>>,
}

const SYMBOLIC_ID: u8 = 0x01;
const NAMESPACE_URI: u8 = 0x02;
const LOCALIZED_TEXT: u8 = 0x04;
const LOCALE: u8 = 0x08;
const ADDITIONAL_INFO: u8 = 0x10;
const INNER_STATUS_CODE: u8 = 0x20;
const INNER_DIAGNOSTIC_INFO: u8 = 0x40;

impl DiagnosticInfo {
    /// An empty diagnostic info (encoded as a single zero byte).
    pub const fn null() -> Self {
        Self {
            symbolic_id: None,
            namespace_uri: None,
            locale: None,
            localized_text: None,
            additional_info: None,
            inner_status_code: None,
            inner_diagnostic_info: None,
        }
    }

    /// `true` when no field is set.
    pub fn is_null(&self) -> bool {
        self.mask() == 0
    }

    fn mask(&self) -> u8 {
        let mut m = 0;
        if self.symbolic_id.is_some() {
            m |= SYMBOLIC_ID;
        }
        if self.namespace_uri.is_some() {
            m |= NAMESPACE_URI;
        }
        if self.localized_text.is_some() {
            m |= LOCALIZED_TEXT;
        }
        if self.locale.is_some() {
            m |= LOCALE;
        }
        if self.additional_info.is_some() {
            m |= ADDITIONAL_INFO;
        }
        if self.inner_status_code.is_some() {
            m |= INNER_STATUS_CODE;
        }
        if self.inner_diagnostic_info.is_some() {
            m |= INNER_DIAGNOSTIC_INFO;
        }
        m
    }

    fn decode_body(dec: &mut Decoder<'_>) -> EncodingResult<Self> {
        let mask = dec.read_u8()?;
        if mask & 0x80 != 0 {
            return Err(EncodingError::InvalidData("reserved DiagnosticInfo mask bit"));
        }
        let opt_i32 = |dec: &mut Decoder<'_>, bit: u8| -> EncodingResult<Option<i32>> {
            if mask & bit != 0 {
                i32::decode(dec).map(Some)
            } else {
                Ok(None)
            }
        };
        let symbolic_id = opt_i32(dec, SYMBOLIC_ID)?;
        let namespace_uri = opt_i32(dec, NAMESPACE_URI)?;
        let locale = opt_i32(dec, LOCALE)?;
        let localized_text = opt_i32(dec, LOCALIZED_TEXT)?;
        let additional_info = if mask & ADDITIONAL_INFO != 0 {
            Some(UaString::decode(dec)?)
        } else {
            None
        };
        let inner_status_code = if mask & INNER_STATUS_CODE != 0 {
            Some(StatusCode::decode(dec)?)
        } else {
            None
        };
        let inner_diagnostic_info = if mask & INNER_DIAGNOSTIC_INFO != 0 {
            Some(Box::new(DiagnosticInfo::decode(dec)?))
        } else {
            None
        };
        Ok(Self {
            symbolic_id,
            namespace_uri,
            locale,
            localized_text,
            additional_info,
            inner_status_code,
            inner_diagnostic_info,
        })
    }
}

impl BinaryEncode for DiagnosticInfo {
    fn byte_len(&self) -> usize {
        let mut n = 1;
        n += 4 * [
            self.symbolic_id,
            self.namespace_uri,
            self.locale,
            self.localized_text,
        ]
        .iter()
        .filter(|v| v.is_some())
        .count();
        n += self.additional_info.as_ref().map_or(0, BinaryEncode::byte_len);
        n += self.inner_status_code.map_or(0, |_| 4);
        n += self
            .inner_diagnostic_info
            .as_ref()
            .map_or(0, |d| crate::encoding::nested_byte_len(|| d.byte_len()));
        n
    }

    fn encode<B: BufMut + ?Sized>(&self, buf: &mut B) -> EncodingResult<()> {
        write_bytes(buf, &[self.mask()])?;
        // note: the encoding order differs from the mask bit order (locale before text)
        for v in [
            self.symbolic_id,
            self.namespace_uri,
            self.locale,
            self.localized_text,
        ]
        .into_iter()
        .flatten()
        {
            v.encode(buf)?;
        }
        if let Some(s) = &self.additional_info {
            s.encode(buf)?;
        }
        if let Some(s) = &self.inner_status_code {
            s.encode(buf)?;
        }
        if let Some(d) = &self.inner_diagnostic_info {
            let _depth = crate::encoding::EncodeDepthGuard::enter()?;
            d.encode(buf)?;
        }
        Ok(())
    }
}

impl BinaryDecode for DiagnosticInfo {
    fn decode(dec: &mut Decoder<'_>) -> EncodingResult<Self> {
        dec.with_nested(Self::decode_body)
    }
}
