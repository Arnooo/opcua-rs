//! Bounded JSON reader (RFC 8259) producing a borrowed [`JsonValue`] tree.
//!
//! Why not `serde_json`: the limits have to be enforced *before* allocating (string lengths,
//! number of array elements / object members, nesting depth, total tree memory) and be
//! expressed with the same [`DecodingOptions`] as the binary decoder; the OPC UA JSON
//! mapping needs order-independent field lookup (a tree) but not serde's data model. A
//! ~400-line recursive-descent reader with explicit limits is smaller to audit than the
//! limit plumbing around `serde_json` (whose own recursion limit is a fixed 128) and keeps
//! opcua-rs-types free of new dependencies.
//!
//! Limits (see [`JsonLimits`]):
//! * the input size is bounded by `max_message_size`;
//! * the nesting depth (arrays + objects) by [`JsonLimits::max_depth`];
//! * every string's *decoded* length is computed in a first scan and checked against
//!   [`JsonLimits::max_string`] before the string is copied (strings without escapes are
//!   borrowed from the input, not copied);
//! * arrays and objects are checked against [`JsonLimits::max_elements`] /
//!   [`JsonLimits::max_members`] while they grow;
//! * every tree node and copied string is charged against `max_decoded_memory` (and the
//!   global [`MemoryBudget`](crate::MemoryBudget), if any) through the [`Decoder`].

use std::borrow::Cow;

use crate::encoding::{Decoder, DecodingOptions, EncodingError, EncodingResult};

/// A parsed JSON value, borrowing from the input where possible.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue<'a> {
    /// `null`
    Null,
    /// `true` / `false`
    Bool(bool),
    /// A number, as its (validated) source text: converted when the target type is known.
    Number(&'a str),
    /// A string.
    String(Cow<'a, str>),
    /// An array.
    Array(Vec<JsonValue<'a>>),
    /// An object, members in document order (duplicate names are kept; lookups return the
    /// first).
    Object(Vec<(Cow<'a, str>, JsonValue<'a>)>),
}

impl<'a> JsonValue<'a> {
    /// The members if this is an object.
    pub fn as_object(&self) -> Option<&[(Cow<'a, str>, JsonValue<'a>)]> {
        match self {
            Self::Object(m) => Some(m),
            _ => None,
        }
    }

    /// The elements if this is an array.
    pub fn as_array(&self) -> Option<&[JsonValue<'a>]> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }

    /// The string if this is a string.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }

    /// `true` for `null`.
    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    /// The first member named `name`, if this is an object that has one.
    pub fn get(&self, name: &str) -> Option<&JsonValue<'a>> {
        self.as_object().and_then(|m| member(m, name))
    }
}

/// The first member named `name`.
pub fn member<'v, 'a>(members: &'v [(Cow<'a, str>, JsonValue<'a>)], name: &str) -> Option<&'v JsonValue<'a>> {
    members.iter().find(|(k, _)| k == name).map(|(_, v)| v)
}

/// Limits of the JSON reader, derived from [`DecodingOptions`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsonLimits {
    /// Maximum input size in bytes (`max_message_size`).
    pub max_input: usize,
    /// Maximum nesting of arrays and objects: `4 × max_recursion_depth + 32` (an OPC UA
    /// nesting level takes up to 3 JSON levels, e.g. a Variant object holding an array of
    /// structures).
    pub max_depth: u32,
    /// Maximum decoded length of a string: the larger of `max_string_length` and the
    /// base64 length of `max_byte_string_length` (the final check happens per type).
    pub max_string: usize,
    /// Maximum number of array elements (`max_array_length`).
    pub max_elements: usize,
    /// Maximum number of object members (`max(max_array_length, 256)`).
    pub max_members: usize,
}

impl JsonLimits {
    /// The limits corresponding to `options`.
    pub fn from_options(options: &DecodingOptions) -> Self {
        Self {
            max_input: options.max_message_size,
            max_depth: options.max_recursion_depth.saturating_mul(4).saturating_add(32),
            max_string: options
                .max_string_length
                .max(options.max_byte_string_length.div_ceil(3).saturating_mul(4)),
            max_elements: options.max_array_length,
            max_members: options.max_array_length.max(256),
        }
    }
}

const VALUE_COST: usize = std::mem::size_of::<JsonValue<'static>>();
const MEMBER_COST: usize = std::mem::size_of::<(Cow<'static, str>, JsonValue<'static>)>();

struct Reader<'a, 'd, 'o> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: u32,
    limits: JsonLimits,
    charge: &'d mut Decoder<'o>,
}

fn syntax(what: &'static str) -> EncodingError {
    EncodingError::InvalidData(what)
}

/// Parse a complete JSON document (surrounding whitespace allowed), charging the tree
/// memory to `charge`.
pub fn parse<'a>(
    src: &'a str,
    limits: JsonLimits,
    charge: &mut Decoder<'_>,
) -> EncodingResult<JsonValue<'a>> {
    if src.len() > limits.max_input {
        return Err(EncodingError::LimitExceeded {
            what: "message",
            length: src.len(),
            limit: limits.max_input,
        });
    }
    let mut r = Reader {
        src,
        bytes: src.as_bytes(),
        pos: 0,
        depth: 0,
        limits,
        charge,
    };
    r.charge.charge(VALUE_COST)?;
    let v = r.value()?;
    r.skip_ws();
    let trailing = r.bytes.len().saturating_sub(r.pos);
    if trailing != 0 {
        return Err(EncodingError::TrailingBytes(trailing));
    }
    Ok(v)
}

impl<'a> Reader<'a, '_, '_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b' ' | b'\t' | b'\n' | b'\r') = self.peek() {
            self.pos += 1;
        }
    }

    fn expect_literal(&mut self, lit: &'static str, v: JsonValue<'a>) -> EncodingResult<JsonValue<'a>> {
        let end = self.pos.saturating_add(lit.len());
        if self.bytes.get(self.pos..end) == Some(lit.as_bytes()) {
            self.pos = end;
            Ok(v)
        } else {
            Err(syntax("invalid JSON literal"))
        }
    }

    fn value(&mut self) -> EncodingResult<JsonValue<'a>> {
        self.skip_ws();
        match self.peek() {
            None => Err(EncodingError::EndOfStream {
                needed: 1,
                remaining: 0,
            }),
            Some(b'n') => self.expect_literal("null", JsonValue::Null),
            Some(b't') => self.expect_literal("true", JsonValue::Bool(true)),
            Some(b'f') => self.expect_literal("false", JsonValue::Bool(false)),
            Some(b'"') => self.string().map(JsonValue::String),
            Some(b'[') => self.nested(Self::array),
            Some(b'{') => self.nested(Self::object),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(_) => Err(syntax("unexpected character in JSON")),
        }
    }

    fn nested(&mut self, f: fn(&mut Self) -> EncodingResult<JsonValue<'a>>) -> EncodingResult<JsonValue<'a>> {
        if self.depth >= self.limits.max_depth {
            return Err(EncodingError::DepthExceeded(self.limits.max_depth));
        }
        self.depth += 1;
        let r = f(self);
        self.depth -= 1;
        r
    }

    fn array(&mut self) -> EncodingResult<JsonValue<'a>> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            if items.len() >= self.limits.max_elements {
                return Err(EncodingError::LimitExceeded {
                    what: "array",
                    length: items.len().saturating_add(1),
                    limit: self.limits.max_elements,
                });
            }
            self.charge.charge(VALUE_COST)?;
            items.push(self.value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                None => {
                    return Err(EncodingError::EndOfStream {
                        needed: 1,
                        remaining: 0,
                    });
                }
                Some(_) => return Err(syntax("expected ',' or ']' in JSON array")),
            }
        }
    }

    fn object(&mut self) -> EncodingResult<JsonValue<'a>> {
        self.pos += 1; // '{'
        let mut members = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(members));
        }
        loop {
            if members.len() >= self.limits.max_members {
                return Err(EncodingError::LimitExceeded {
                    what: "JSON object members",
                    length: members.len().saturating_add(1),
                    limit: self.limits.max_members,
                });
            }
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(syntax("expected a member name in JSON object"));
            }
            let key = self.string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(syntax("expected ':' in JSON object"));
            }
            self.pos += 1;
            self.charge.charge(MEMBER_COST)?;
            let v = self.value()?;
            members.push((key, v));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(members));
                }
                None => {
                    return Err(EncodingError::EndOfStream {
                        needed: 1,
                        remaining: 0,
                    });
                }
                Some(_) => return Err(syntax("expected ',' or '}' in JSON object")),
            }
        }
    }

    fn digits(&mut self) -> usize {
        let start = self.pos;
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        self.pos - start
    }

    fn number(&mut self) -> EncodingResult<JsonValue<'a>> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return Err(syntax("invalid JSON number")),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if self.digits() == 0 {
                return Err(syntax("invalid JSON number"));
            }
        }
        if let Some(b'e' | b'E') = self.peek() {
            self.pos += 1;
            if let Some(b'+' | b'-') = self.peek() {
                self.pos += 1;
            }
            if self.digits() == 0 {
                return Err(syntax("invalid JSON number"));
            }
        }
        let len = self.pos - start;
        if len > self.limits.max_string {
            return Err(EncodingError::LimitExceeded {
                what: "JSON number",
                length: len,
                limit: self.limits.max_string,
            });
        }
        self.src
            .get(start..self.pos)
            .map(JsonValue::Number)
            .ok_or(syntax("invalid JSON number"))
    }

    fn hex4(&self, at: usize) -> EncodingResult<u32> {
        let s = self
            .src
            .get(at..at.saturating_add(4))
            .ok_or(EncodingError::EndOfStream {
                needed: 4,
                remaining: 0,
            })?;
        if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(syntax("invalid \\u escape in JSON string"));
        }
        u32::from_str_radix(s, 16).map_err(|_| syntax("invalid \\u escape in JSON string"))
    }

    /// Decode the escape starting at `at` (just after the backslash): (char, bytes consumed).
    fn escape(&self, at: usize) -> EncodingResult<(char, usize)> {
        let c = match self.bytes.get(at) {
            Some(b'"') => '"',
            Some(b'\\') => '\\',
            Some(b'/') => '/',
            Some(b'b') => '\u{8}',
            Some(b'f') => '\u{c}',
            Some(b'n') => '\n',
            Some(b'r') => '\r',
            Some(b't') => '\t',
            Some(b'u') => {
                let hi = self.hex4(at + 1)?;
                if (0xD800..0xDC00).contains(&hi) {
                    if self.bytes.get(at + 5..at + 7) != Some(b"\\u".as_slice()) {
                        return Err(syntax("unpaired surrogate in JSON string"));
                    }
                    let lo = self.hex4(at + 7)?;
                    if !(0xDC00..0xE000).contains(&lo) {
                        return Err(syntax("unpaired surrogate in JSON string"));
                    }
                    let cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                    let c = char::from_u32(cp).ok_or(syntax("invalid \\u escape in JSON string"))?;
                    return Ok((c, 11));
                }
                let c = char::from_u32(hi).ok_or(syntax("unpaired surrogate in JSON string"))?;
                return Ok((c, 5));
            }
            Some(_) => return Err(syntax("invalid escape in JSON string")),
            None => {
                return Err(EncodingError::EndOfStream {
                    needed: 1,
                    remaining: 0,
                });
            }
        };
        Ok((c, 1))
    }

    fn string(&mut self) -> EncodingResult<Cow<'a, str>> {
        self.pos += 1; // opening quote
        let start = self.pos;
        // first pass: find the end, validate, compute the decoded length
        let mut i = start;
        let mut decoded_len = 0usize;
        let mut escaped = false;
        loop {
            match self.bytes.get(i) {
                None => {
                    return Err(EncodingError::EndOfStream {
                        needed: 1,
                        remaining: 0,
                    });
                }
                Some(b'"') => break,
                Some(b'\\') => {
                    let (c, used) = self.escape(i + 1)?;
                    decoded_len += c.len_utf8();
                    i += 1 + used;
                    escaped = true;
                }
                Some(&b) if b < 0x20 => return Err(syntax("control character in JSON string")),
                Some(_) => {
                    decoded_len += 1;
                    i += 1;
                }
            }
            if decoded_len > self.limits.max_string {
                return Err(EncodingError::LimitExceeded {
                    what: "string",
                    length: decoded_len,
                    limit: self.limits.max_string,
                });
            }
        }
        let end = i;
        self.pos = end + 1;
        let raw = self
            .src
            .get(start..end)
            .ok_or(syntax("invalid UTF-8 in JSON string"))?;
        if !escaped {
            return Ok(Cow::Borrowed(raw));
        }
        self.charge.charge(decoded_len)?;
        let mut out = String::with_capacity(decoded_len);
        let mut j = start;
        while j < end {
            // copy the run up to the next backslash
            let run_end = self
                .bytes
                .get(j..end)
                .and_then(|s| s.iter().position(|&b| b == b'\\'))
                .map_or(end, |p| j + p);
            out.push_str(
                self.src
                    .get(j..run_end)
                    .ok_or(syntax("invalid UTF-8 in JSON string"))?,
            );
            j = run_end;
            if j < end {
                let (c, used) = self.escape(j + 1)?;
                out.push(c);
                j += 1 + used;
            }
        }
        Ok(Cow::Owned(out))
    }
}
