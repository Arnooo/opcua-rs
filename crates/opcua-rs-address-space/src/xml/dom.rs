//! A small, bounded XML tree built with quick-xml.
//!
//! Security: DOCTYPE declarations are rejected, so no entity can be declared (no "billion
//! laughs", no external entities); only the five predefined entities and character
//! references are resolved. Input size, nesting depth, element count and attribute count are
//! bounded.

use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};

use crate::error::{AddressSpaceError, xml_err};

/// Limits applied while parsing.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DomLimits {
    pub max_depth: usize,
    pub max_elements: usize,
    pub max_attributes: usize,
}

/// An element: local name (namespace prefix stripped), attributes, children and text.
#[derive(Debug, Clone, Default)]
pub(crate) struct Element {
    pub name: String,
    pub attrs: Vec<(String, String)>,
    pub children: Vec<Element>,
    pub text: String,
}

impl Element {
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn child(&self, name: &str) -> Option<&Element> {
        self.children.iter().find(|c| c.name == name)
    }

    pub fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Element> + 'a {
        self.children.iter().filter(move |c| c.name == name)
    }

    /// Trimmed text content.
    pub fn text(&self) -> &str {
        self.text.trim()
    }

    pub fn child_text(&self, name: &str) -> Option<&str> {
        self.child(name).map(Element::text)
    }
}

fn local(name: &str) -> &str {
    name.rsplit_once(':').map_or(name, |(_, l)| l)
}

fn open(e: &BytesStart<'_>, limits: &DomLimits) -> Result<Element, AddressSpaceError> {
    let name = local(e.name().as_ref()).to_owned();
    let mut attrs = Vec::new();
    for a in e.attributes() {
        let a = a.map_err(|e| xml_err(format!("attribute: {e}")))?;
        let key = a.key.as_ref();
        if key == "xmlns" || key.starts_with("xmlns:") {
            continue;
        }
        if attrs.len() >= limits.max_attributes {
            return Err(AddressSpaceError::LimitExceeded(
                "too many attributes on an element".into(),
            ));
        }
        let value = a
            .normalized_value(quick_xml::XmlVersion::Implicit1_0)
            .map_err(|e| xml_err(format!("attribute value: {e}")))?;
        attrs.push((local(key).to_owned(), value.into_owned()));
    }
    Ok(Element {
        name,
        attrs,
        children: Vec::new(),
        text: String::new(),
    })
}

fn predefined_entity(name: &str) -> Option<char> {
    Some(match name {
        "lt" => '<',
        "gt" => '>',
        "amp" => '&',
        "apos" => '\'',
        "quot" => '"',
        _ => return None,
    })
}

/// Parse a whole document and return its root element.
pub(crate) fn parse(xml: &str, limits: &DomLimits) -> Result<Element, AddressSpaceError> {
    let mut reader = Reader::from_str(xml);
    let cfg = reader.config_mut();
    cfg.trim_text(false);
    cfg.expand_empty_elements = false;
    let mut stack: Vec<Element> = Vec::new();
    let mut root: Option<Element> = None;
    let mut count = 0usize;
    loop {
        let ev = reader
            .read_event()
            .map_err(|e| xml_err(format!("at byte {}: {e}", reader.buffer_position())))?;
        match ev {
            Event::Start(_) | Event::Empty(_) if root.is_some() && stack.is_empty() => {
                return Err(xml_err("content after the root element"));
            }
            Event::Start(e) => {
                count += 1;
                if count > limits.max_elements {
                    return Err(AddressSpaceError::LimitExceeded("too many XML elements".into()));
                }
                if stack.len() >= limits.max_depth {
                    return Err(AddressSpaceError::LimitExceeded("XML nesting too deep".into()));
                }
                stack.push(open(&e, limits)?);
            }
            Event::Empty(e) => {
                count += 1;
                if count > limits.max_elements {
                    return Err(AddressSpaceError::LimitExceeded("too many XML elements".into()));
                }
                let el = open(&e, limits)?;
                match stack.last_mut() {
                    Some(parent) => parent.children.push(el),
                    None => root = Some(el),
                }
            }
            Event::End(e) => {
                let el = stack.pop().ok_or_else(|| xml_err("unbalanced end tag"))?;
                if el.name != local(e.name().as_ref()) {
                    return Err(xml_err(format!("mismatched end tag </{}>", el.name)));
                }
                match stack.last_mut() {
                    Some(parent) => parent.children.push(el),
                    None => root = Some(el),
                }
            }
            Event::Text(t) => {
                if let Some(cur) = stack.last_mut() {
                    cur.text.push_str(&t.xml10_content());
                } else if !t.xml10_content().trim().is_empty() {
                    return Err(xml_err("text outside of the root element"));
                }
            }
            Event::CData(t) => {
                if let Some(cur) = stack.last_mut() {
                    cur.text.push_str(&t.xml10_content());
                }
            }
            Event::GeneralRef(r) => {
                let ch = match r
                    .resolve_char_ref()
                    .map_err(|e| xml_err(format!("character reference: {e}")))?
                {
                    Some(c) => c,
                    None => {
                        predefined_entity(&r).ok_or_else(|| xml_err(format!("unknown entity &{};", &*r)))?
                    }
                };
                if let Some(cur) = stack.last_mut() {
                    cur.text.push(ch);
                }
            }
            Event::DocType(_) => {
                return Err(xml_err("DOCTYPE declarations are not allowed"));
            }
            Event::Decl(_) | Event::PI(_) | Event::Comment(_) => {}
            Event::Eof => break,
        }
    }
    if !stack.is_empty() {
        return Err(xml_err("unexpected end of document"));
    }
    root.ok_or_else(|| xml_err("empty document"))
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]
    use super::*;

    const L: DomLimits = DomLimits {
        max_depth: 16,
        max_elements: 1000,
        max_attributes: 8,
    };

    #[test]
    fn parses_entities_and_prefixes() {
        let d = parse(
            r#"<?xml version="1.0"?><a:R xmlns:a="x" k="1 &amp; 2"><B>x &lt; y &#65;</B><C/></a:R>"#,
            &L,
        )
        .unwrap();
        assert_eq!(d.name, "R");
        assert_eq!(d.attr("k"), Some("1 & 2"));
        assert_eq!(d.child_text("B"), Some("x < y A"));
        assert!(d.child("C").is_some());
    }

    #[test]
    fn rejects_hostile_documents() {
        let laughs = r#"<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;">]><R>&lol2;</R>"#;
        assert!(parse(laughs, &L).is_err());
        assert!(parse("<R>&ext;</R>", &L).is_err());
        let deep = format!("{}{}", "<a>".repeat(100), "</a>".repeat(100));
        assert!(matches!(
            parse(&deep, &L),
            Err(AddressSpaceError::LimitExceeded(_))
        ));
        let many = format!("<R>{}</R>", "<a/>".repeat(2000));
        assert!(matches!(
            parse(&many, &L),
            Err(AddressSpaceError::LimitExceeded(_))
        ));
        assert!(parse("<R><a></R>", &L).is_err());
        assert!(parse("<R/><S/>", &L).is_err());
    }
}
