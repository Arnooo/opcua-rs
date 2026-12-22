//! Parser for OPC UA binary schema dictionaries (`Opc.Ua.Types.bsd`, Part 3 Annex C).

use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};

use crate::Error;

/// A type reference such as `opc:Int32` or `tns:ReadValueId`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeRef {
    /// Namespace prefix (`opc`, `ua`, `tns`).
    pub prefix: String,
    /// Local name.
    pub name: String,
}

/// A `<opc:Field>`.
#[derive(Debug, Clone)]
pub struct Field {
    pub name: String,
    pub type_ref: TypeRef,
    pub length_field: Option<String>,
    pub switch_field: Option<String>,
    pub switch_value: Option<u32>,
    /// `Length` attribute (bit count of `opc:Bit` fields).
    pub length: Option<u32>,
}

/// A `<opc:StructuredType>`.
#[derive(Debug, Clone)]
pub struct StructType {
    pub name: String,
    pub base: Option<TypeRef>,
    pub doc: Option<String>,
    pub fields: Vec<Field>,
}

/// A `<opc:EnumeratedType>`.
#[derive(Debug, Clone)]
pub struct EnumType {
    pub name: String,
    pub bits: u32,
    pub option_set: bool,
    pub doc: Option<String>,
    pub values: Vec<(String, i64)>,
}

/// A parsed dictionary, in document order.
#[derive(Debug, Default)]
pub struct Dictionary {
    pub structs: Vec<StructType>,
    pub enums: Vec<EnumType>,
}

fn attr(e: &BytesStart<'_>, name: &str) -> Result<Option<String>, Error> {
    for a in e.attributes() {
        let a = a.map_err(|err| Error(format!("bad attribute: {err}")))?;
        if a.key.local_name().as_ref() == name.as_bytes() {
            let v = a
                .unescape_value()
                .map_err(|err| Error(format!("bad attribute value: {err}")))?;
            return Ok(Some(v.into_owned()));
        }
    }
    Ok(None)
}

fn req_attr(e: &BytesStart<'_>, name: &str) -> Result<String, Error> {
    attr(e, name)?.ok_or_else(|| Error(format!("missing attribute {name}")))
}

fn parse_type_ref(s: &str) -> TypeRef {
    match s.split_once(':') {
        Some((p, n)) => TypeRef {
            prefix: p.to_owned(),
            name: n.to_owned(),
        },
        None => TypeRef {
            prefix: String::new(),
            name: s.to_owned(),
        },
    }
}

fn parse_num<T: std::str::FromStr>(s: Option<String>, what: &str) -> Result<Option<T>, Error> {
    s.map(|v| v.parse::<T>().map_err(|_| Error(format!("invalid {what} {v:?}"))))
        .transpose()
}

fn parse_field(e: &BytesStart<'_>) -> Result<Field, Error> {
    Ok(Field {
        name: req_attr(e, "Name")?,
        type_ref: parse_type_ref(&req_attr(e, "TypeName")?),
        length_field: attr(e, "LengthField")?,
        switch_field: attr(e, "SwitchField")?,
        switch_value: parse_num(attr(e, "SwitchValue")?, "SwitchValue")?,
        length: parse_num(attr(e, "Length")?, "Length")?,
    })
}

enum Current {
    None,
    Struct(StructType),
    Enum(EnumType),
}

/// Parse a binary schema dictionary.
pub fn parse(xml: &str) -> Result<Dictionary, Error> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut dict = Dictionary::default();
    let mut current = Current::None;
    let mut in_doc = false;
    loop {
        let ev = reader
            .read_event()
            .map_err(|e| Error(format!("XML error: {e}")))?;
        match ev {
            Event::Start(e) => open(&e, &mut current, &mut in_doc)?,
            Event::Empty(e) => {
                open(&e, &mut current, &mut in_doc)?;
                close(e.local_name().as_ref(), &mut current, &mut dict, &mut in_doc);
            }
            Event::End(e) => close(e.local_name().as_ref(), &mut current, &mut dict, &mut in_doc),
            Event::Text(t) => {
                if in_doc {
                    let text = t.unescape().map_err(|e| Error(format!("XML text error: {e}")))?;
                    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
                    match &mut current {
                        Current::Struct(s) => s.doc = Some(text),
                        Current::Enum(en) => en.doc = Some(text),
                        Current::None => {}
                    }
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    Ok(dict)
}

fn open(e: &BytesStart<'_>, current: &mut Current, in_doc: &mut bool) -> Result<(), Error> {
    match e.local_name().as_ref() {
        b"StructuredType" => {
            *current = Current::Struct(StructType {
                name: req_attr(e, "Name")?,
                base: attr(e, "BaseType")?.as_deref().map(parse_type_ref),
                doc: None,
                fields: Vec::new(),
            });
        }
        b"EnumeratedType" => {
            *current = Current::Enum(EnumType {
                name: req_attr(e, "Name")?,
                bits: parse_num(attr(e, "LengthInBits")?, "LengthInBits")?.unwrap_or(32),
                option_set: attr(e, "IsOptionSet")?.as_deref() == Some("true"),
                doc: None,
                values: Vec::new(),
            });
        }
        b"Field" => {
            if let Current::Struct(s) = current {
                s.fields.push(parse_field(e)?);
            }
        }
        b"EnumeratedValue" => {
            if let Current::Enum(en) = current {
                let name = req_attr(e, "Name")?;
                let value = parse_num(attr(e, "Value")?, "Value")?
                    .ok_or_else(|| Error(format!("enumerated value {name} without Value")))?;
                en.values.push((name, value));
            }
        }
        b"Documentation" => *in_doc = true,
        _ => {}
    }
    Ok(())
}

fn close(name: &[u8], current: &mut Current, dict: &mut Dictionary, in_doc: &mut bool) {
    match name {
        b"Documentation" => *in_doc = false,
        b"StructuredType" | b"EnumeratedType" => match std::mem::replace(current, Current::None) {
            Current::Struct(s) => dict.structs.push(s),
            Current::Enum(e) => dict.enums.push(e),
            Current::None => {}
        },
        _ => {}
    }
}
