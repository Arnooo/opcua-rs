//! [`JsonEncoder`]: a JSON text writer with the OPC UA field omission rules.

use std::fmt::Write as _;

use super::{JsonContext, JsonEncode, JsonEncoding};
use crate::encoding::{EncodingError, EncodingResult};

/// Maximum nesting of JSON arrays and objects the encoder writes (A-03): deeper values fail
/// with [`EncodingError::DepthExceeded`] instead of overflowing the stack.
pub const MAX_JSON_ENCODING_DEPTH: u32 = 512;

/// Writes OPC UA values as JSON text.
///
/// Values implement [`JsonEncode`]; structures write their fields with
/// [`field`](Self::field), which applies the omission rule of the [`JsonEncoding`]:
///
/// | encoding | omitted fields |
/// |---|---|
/// | [`Compact`](JsonEncoding::Compact) | fields equal to their default value (see [`JsonEncode::json_is_default`]) |
/// | [`Verbose`](JsonEncoding::Verbose) | none (null values are written as `null`) |
/// | [`Reversible`](JsonEncoding::Reversible), [`NonReversible`](JsonEncoding::NonReversible) | null arrays only (like node-opcua) |
#[derive(Debug)]
pub struct JsonEncoder<'a> {
    out: String,
    encoding: JsonEncoding,
    context: &'a JsonContext,
    depth: u32,
    needs_comma: bool,
}

impl<'a> JsonEncoder<'a> {
    /// A new encoder writing `encoding` with the namespace / server tables of `context`.
    pub fn new(encoding: JsonEncoding, context: &'a JsonContext) -> Self {
        Self {
            out: String::new(),
            encoding,
            context,
            depth: 0,
            needs_comma: false,
        }
    }

    /// The encoding being written.
    pub fn encoding(&self) -> JsonEncoding {
        self.encoding
    }

    /// The namespace / server tables.
    pub fn context(&self) -> &'a JsonContext {
        self.context
    }

    /// The text written so far.
    pub fn as_str(&self) -> &str {
        &self.out
    }

    /// The text written.
    pub fn into_string(self) -> String {
        self.out
    }

    fn sep(&mut self) {
        if self.needs_comma {
            self.out.push(',');
        }
    }

    fn done(&mut self) {
        self.needs_comma = true;
    }

    /// Write `null`.
    pub fn write_null(&mut self) {
        self.sep();
        self.out.push_str("null");
        self.done();
    }

    /// Write `true` / `false`.
    pub fn write_bool(&mut self, v: bool) {
        self.sep();
        self.out.push_str(if v { "true" } else { "false" });
        self.done();
    }

    /// Write an integer as a JSON number.
    pub fn write_i64(&mut self, v: i64) {
        self.sep();
        let _ = write!(self.out, "{v}");
        self.done();
    }

    /// Write an unsigned integer as a JSON number.
    pub fn write_u64(&mut self, v: u64) {
        self.sep();
        let _ = write!(self.out, "{v}");
        self.done();
    }

    /// Write a `Double`: a JSON number, or the strings `"NaN"`, `"Infinity"`, `"-Infinity"`
    /// (Part 6, §5.4.2.3).
    pub fn write_f64(&mut self, v: f64) {
        self.sep();
        if v.is_nan() {
            self.out.push_str("\"NaN\"");
        } else if v.is_infinite() {
            self.out
                .push_str(if v > 0.0 { "\"Infinity\"" } else { "\"-Infinity\"" });
        } else if v != 0.0 && (v.abs() >= 1e21 || v.abs() < 1e-6) {
            let _ = write!(self.out, "{v:e}");
        } else {
            let _ = write!(self.out, "{v}");
        }
        self.done();
    }

    /// Write a `Float` (shortest representation that reads back as the same `f32`).
    pub fn write_f32(&mut self, v: f32) {
        self.sep();
        if v.is_nan() {
            self.out.push_str("\"NaN\"");
        } else if v.is_infinite() {
            self.out
                .push_str(if v > 0.0 { "\"Infinity\"" } else { "\"-Infinity\"" });
        } else if v != 0.0 && (v.abs() >= 1e21 || v.abs() < 1e-6) {
            let _ = write!(self.out, "{v:e}");
        } else {
            let _ = write!(self.out, "{v}");
        }
        self.done();
    }

    /// Write a JSON string (escaped).
    pub fn write_str(&mut self, s: &str) {
        self.sep();
        self.push_escaped(s);
        self.done();
    }

    /// Write a JSON string built with `format_args!` (escaped).
    pub fn write_display(&mut self, v: impl std::fmt::Display) {
        let s = v.to_string();
        self.write_str(&s);
    }

    fn push_escaped(&mut self, s: &str) {
        self.out.reserve(s.len() + 2);
        self.out.push('"');
        let mut run_start = 0;
        for (i, b) in s.bytes().enumerate() {
            let esc: Option<&str> = match b {
                b'"' => Some("\\\""),
                b'\\' => Some("\\\\"),
                b'\n' => Some("\\n"),
                b'\r' => Some("\\r"),
                b'\t' => Some("\\t"),
                0x08 => Some("\\b"),
                0x0C => Some("\\f"),
                0..0x20 => None,
                _ => continue,
            };
            self.out.push_str(s.get(run_start..i).unwrap_or(""));
            match esc {
                Some(e) => self.out.push_str(e),
                None => {
                    let _ = write!(self.out, "\\u{b:04x}");
                }
            }
            run_start = i + 1;
        }
        self.out.push_str(s.get(run_start..).unwrap_or(""));
        self.out.push('"');
    }

    fn enter(&mut self) -> EncodingResult<()> {
        if self.depth >= MAX_JSON_ENCODING_DEPTH {
            return Err(EncodingError::DepthExceeded(MAX_JSON_ENCODING_DEPTH));
        }
        self.depth += 1;
        Ok(())
    }

    /// Start an object (`{`).
    pub fn begin_object(&mut self) -> EncodingResult<()> {
        self.enter()?;
        self.sep();
        self.out.push('{');
        self.needs_comma = false;
        Ok(())
    }

    /// End an object (`}`).
    pub fn end_object(&mut self) {
        self.out.push('}');
        self.depth = self.depth.saturating_sub(1);
        self.done();
    }

    /// Start an array (`[`).
    pub fn begin_array(&mut self) -> EncodingResult<()> {
        self.enter()?;
        self.sep();
        self.out.push('[');
        self.needs_comma = false;
        Ok(())
    }

    /// End an array (`]`).
    pub fn end_array(&mut self) {
        self.out.push(']');
        self.depth = self.depth.saturating_sub(1);
        self.done();
    }

    /// Write a member name (inside an object); the value must follow.
    pub fn key(&mut self, name: &str) {
        self.sep();
        self.push_escaped(name);
        self.out.push(':');
        self.needs_comma = false;
    }

    /// `true` if a structure field holding `value` is omitted in the current encoding.
    pub fn omits<T: JsonEncode + ?Sized>(&self, value: &T) -> bool {
        match self.encoding {
            JsonEncoding::Compact => value.json_is_default(),
            JsonEncoding::Verbose => false,
            JsonEncoding::Reversible | JsonEncoding::NonReversible => value.json_is_absent(),
        }
    }

    /// Write the structure field `name`, unless the encoding omits it (see [`omits`](Self::omits)).
    pub fn field<T: JsonEncode + ?Sized>(&mut self, name: &str, value: &T) -> EncodingResult<()> {
        if self.omits(value) {
            return Ok(());
        }
        self.key(name);
        value.json_encode(self)
    }

    /// Write the member `name` whatever its value.
    pub fn member<T: JsonEncode + ?Sized>(&mut self, name: &str, value: &T) -> EncodingResult<()> {
        self.key(name);
        value.json_encode(self)
    }

    /// Write a JSON array of `values`.
    pub fn array<T: JsonEncode>(&mut self, values: &[T]) -> EncodingResult<()> {
        self.begin_array()?;
        for v in values {
            v.json_encode(self)?;
        }
        self.end_array();
        Ok(())
    }
}
