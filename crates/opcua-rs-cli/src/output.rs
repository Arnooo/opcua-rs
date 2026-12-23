//! Output of the command: text or JSON, without any control character coming from a server.

use std::fmt::Write as _;
use std::io::{self, BufWriter, Write};

use opcua_rs_types::json::{JsonContext, JsonEncode, JsonEncoding, to_json_string};

use crate::error::CliError;

/// Characters that could change the display or the meaning of the text around them: control
/// characters (escape sequences), line separators, invisible and bidirectional formatting.
fn is_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{00AD}' | '\u{061C}' | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}' | '\u{FEFF}' | '\u{FFF9}'..='\u{FFFB}' | '\u{E0000}'..='\u{E007F}')
}

/// Replaces the control and formatting characters of a text by `\u{..}` escapes.
pub fn sanitize(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if is_unsafe(c) {
            let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out
}

/// A JSON document being built (object members in order).
#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    /// `null`
    Null,
    /// A boolean.
    Bool(bool),
    /// An integer.
    Int(i64),
    /// A string.
    Str(String),
    /// An array.
    Array(Vec<Json>),
    /// An object.
    Object(Vec<(&'static str, Json)>),
    /// A document already encoded.
    Raw(String),
}

impl Json {
    /// An OPC UA value in the JSON encoding of OPC 10000-6 (Compact).
    pub fn ua<T: JsonEncode + ?Sized>(value: &T) -> Self {
        match to_json_string(value, JsonEncoding::Compact, &JsonContext::default()) {
            Ok(s) => Self::Raw(s),
            Err(_) => Self::Null,
        }
    }

    /// A string, from anything that can be displayed.
    pub fn text(value: impl std::fmt::Display) -> Self {
        Self::Str(value.to_string())
    }

    /// A count.
    pub fn count(n: usize) -> Self {
        Self::Int(i64::try_from(n).unwrap_or(i64::MAX))
    }

    fn write(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(b) => {
                let _ = write!(out, "{b}");
            }
            Self::Int(i) => {
                let _ = write!(out, "{i}");
            }
            Self::Str(s) => write_string(s, out),
            Self::Raw(s) => write_raw(s, out),
            Self::Array(v) => {
                out.push('[');
                for (i, x) in v.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    x.write(out);
                }
                out.push(']');
            }
            Self::Object(m) => {
                out.push('{');
                for (i, (k, x)) in m.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_string(k, out);
                    out.push(':');
                    x.write(out);
                }
                out.push('}');
            }
        }
    }
}

impl std::fmt::Display for Json {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = String::new();
        self.write(&mut s);
        f.write_str(&s)
    }
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c => write_char(c, out),
        }
    }
    out.push('"');
}

fn write_char(c: char, out: &mut String) {
    if is_unsafe(c) {
        let mut units = [0u16; 2];
        for u in c.encode_utf16(&mut units) {
            let _ = write!(out, "\\u{u:04x}");
        }
    } else {
        out.push(c);
    }
}

/// Unsafe characters of an encoded document can only be inside its strings.
fn write_raw(s: &str, out: &mut String) {
    for c in s.chars() {
        write_char(c, out);
    }
}

/// Where the results go.
pub struct Output {
    json: bool,
    writer: Box<dyn Write + Send>,
}

impl std::fmt::Debug for Output {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Output")
            .field("json", &self.json)
            .finish_non_exhaustive()
    }
}

impl Output {
    /// The standard output.
    pub fn stdout(json: bool) -> Self {
        Self::new(json, Box::new(BufWriter::new(io::stdout())))
    }

    /// Any writer.
    pub fn new(json: bool, writer: Box<dyn Write + Send>) -> Self {
        Self { json, writer }
    }

    /// `true` with `--json`.
    pub fn is_json(&self) -> bool {
        self.json
    }

    /// Prints one line of text, sanitized.
    pub fn line(&mut self, text: impl AsRef<str>) -> Result<(), CliError> {
        writeln!(self.writer, "{}", sanitize(text.as_ref())).map_err(CliError::Output)
    }

    /// Prints one JSON document on its own line.
    pub fn json(&mut self, value: &Json) -> Result<(), CliError> {
        writeln!(self.writer, "{value}").map_err(CliError::Output)
    }

    /// Prints a table with aligned columns.
    pub fn table(&mut self, header: &[&str], rows: &[Vec<String>]) -> Result<(), CliError> {
        // long cells are printed whole but do not widen the column
        const MAX_WIDTH: usize = 60;
        let rows: Vec<Vec<String>> = rows
            .iter()
            .map(|r| r.iter().map(|c| sanitize(c)).collect())
            .collect();
        let widths: Vec<usize> = header
            .iter()
            .enumerate()
            .map(|(i, h)| {
                rows.iter()
                    .filter_map(|r| r.get(i))
                    .map(|c| c.chars().count())
                    .chain([h.len()])
                    .max()
                    .unwrap_or(0)
                    .min(MAX_WIDTH)
            })
            .collect();
        let format = |cells: &mut dyn Iterator<Item = &str>| {
            let mut line = String::new();
            for (c, w) in cells.zip(&widths) {
                let _ = write!(line, "{c:<w$}  ");
            }
            line.trim_end().to_owned()
        };
        self.line(format(&mut header.iter().copied()))?;
        for r in &rows {
            self.line(format(&mut r.iter().map(String::as_str)))?;
        }
        Ok(())
    }

    /// Sends what is buffered.
    pub fn flush(&mut self) -> Result<(), CliError> {
        self.writer.flush().map_err(CliError::Output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_escape_sequence() {
        assert_eq!(sanitize("a\x1b[31mred\x07"), "a\\u{1b}[31mred\\u{7}");
        assert_eq!(
            sanitize("x\u{9b}2J\r\n\u{202e}y\u{7f}"),
            "x\\u{9b}2J\\u{d}\\u{a}\\u{202e}y\\u{7f}"
        );
        assert_eq!(
            sanitize("Température 21 °C \u{1F600}"),
            "Température 21 °C \u{1F600}"
        );
    }

    #[test]
    fn json() {
        let j = Json::Object(vec![
            ("a", Json::Str("q\"\\\n\x1b\u{9b}\u{E0001}é".into())),
            (
                "b",
                Json::Array(vec![Json::Int(-1), Json::Null, Json::Bool(true)]),
            ),
            ("c", Json::ua(&opcua_rs_types::Variant::from("x\u{9b}"))),
        ]);
        assert_eq!(
            j.to_string(),
            "{\"a\":\"q\\\"\\\\\\n\\u001b\\u009b\\udb40\\udc01é\",\"b\":[-1,null,true],\
             \"c\":{\"UaType\":12,\"Value\":\"x\\u009b\"}}"
        );
    }
}
