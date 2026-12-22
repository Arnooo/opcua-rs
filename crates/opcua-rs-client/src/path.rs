//! Text form of relative paths (OPC 10000-4 Annex A.2), like node-opcua `makeRelativePath`
//! / `makeBrowsePath`.
//!
//! | Syntax | Meaning |
//! |---|---|
//! | `/Name` | follow `HierarchicalReferences` (and subtypes) forward to a target named `Name` |
//! | `.Name` | follow `Aggregates` (and subtypes) forward |
//! | `<HasComponent>Name` | follow the named reference type (and subtypes) |
//! | `<#HasComponent>Name` | ... without subtypes |
//! | `<!HasChild>Name` | ... inverse |
//! | `<ns=1;i=4001>Name` | reference type given by node id |
//! | `2:Name` | target name in namespace 2 |
//! | `&` | escapes the next character (`&/`, `&.`, `&<`, `&>`, `&:`, `&&`) |
//!
//! Reference type names are resolved against namespace 0 (`ReferenceTypeId::from_name`).

use opcua_rs_types::{
    BrowsePath, NodeId, QualifiedName, ReferenceTypeId, RelativePath, RelativePathElement, StatusCode,
};

/// Maximum length of a relative path string.
const MAX_PATH_LEN: usize = 4096;

fn read_name(chars: &[char], i: &mut usize) -> Result<(String, bool), StatusCode> {
    // returns the name and whether a ':' namespace separator was escaped
    let mut out = String::new();
    let mut escaped_colon = false;
    while let Some(&c) = chars.get(*i) {
        match c {
            '&' => {
                let next = chars
                    .get(*i + 1)
                    .copied()
                    .ok_or(StatusCode::BAD_BROWSE_NAME_INVALID)?;
                if next == ':' && !out.chars().any(|c| c == ':') {
                    escaped_colon = true;
                }
                out.push(next);
                *i += 2;
            }
            '/' | '.' | '<' | '>' => break,
            _ => {
                out.push(c);
                *i += 1;
            }
        }
    }
    Ok((out, escaped_colon))
}

fn qualified(s: &str, escaped_colon: bool) -> QualifiedName {
    if !escaped_colon
        && let Some((ns, name)) = s.split_once(':')
        && let Ok(ns) = ns.parse::<u16>()
    {
        return QualifiedName::new(ns, name);
    }
    QualifiedName::new(0, s)
}

fn reference_type(name: &str) -> Result<NodeId, StatusCode> {
    if let Some(id) = ReferenceTypeId::from_name(name) {
        return Ok(id.into());
    }
    let plain = name.strip_prefix("0:").unwrap_or(name);
    if let Some(id) = ReferenceTypeId::from_name(plain) {
        return Ok(id.into());
    }
    name.parse::<NodeId>()
        .map_err(|_| StatusCode::BAD_REFERENCE_TYPE_ID_INVALID)
}

/// Parses a relative path such as `/Objects/Server.ServerStatus.State`.
///
/// Errors: `BadBrowseNameInvalid` (syntax), `BadReferenceTypeIdInvalid` (unknown
/// reference type name).
pub fn parse_relative_path(path: &str) -> Result<RelativePath, StatusCode> {
    if path.len() > MAX_PATH_LEN {
        return Err(StatusCode::BAD_BROWSE_NAME_INVALID);
    }
    let chars: Vec<char> = path.chars().collect();
    let mut i = 0;
    let mut elements = Vec::new();
    while let Some(&c) = chars.get(i) {
        i += 1;
        let (reference_type_id, is_inverse, include_subtypes) = match c {
            '/' => (ReferenceTypeId::HierarchicalReferences.into(), false, true),
            '.' => (ReferenceTypeId::Aggregates.into(), false, true),
            '<' => {
                let mut inverse = false;
                let mut subtypes = true;
                while let Some(&m) = chars.get(i) {
                    match m {
                        '#' => subtypes = false,
                        '!' => inverse = true,
                        _ => break,
                    }
                    i += 1;
                }
                let mut name = String::new();
                loop {
                    match chars.get(i) {
                        Some('>') => break,
                        Some('&') => {
                            let next = chars.get(i + 1).ok_or(StatusCode::BAD_BROWSE_NAME_INVALID)?;
                            name.push(*next);
                            i += 2;
                        }
                        Some(c) => {
                            name.push(*c);
                            i += 1;
                        }
                        None => return Err(StatusCode::BAD_BROWSE_NAME_INVALID),
                    }
                }
                i += 1; // '>'
                if name.is_empty() {
                    return Err(StatusCode::BAD_BROWSE_NAME_INVALID);
                }
                (reference_type(&name)?, inverse, subtypes)
            }
            _ => return Err(StatusCode::BAD_BROWSE_NAME_INVALID),
        };
        let (name, escaped) = read_name(&chars, &mut i)?;
        if name.is_empty() && chars.get(i).is_some() {
            // only the last element may have an empty target name
            return Err(StatusCode::BAD_BROWSE_NAME_INVALID);
        }
        elements.push(RelativePathElement {
            reference_type_id,
            is_inverse,
            include_subtypes,
            target_name: qualified(&name, escaped),
        });
    }
    if elements.is_empty() {
        return Err(StatusCode::BAD_BROWSE_NAME_INVALID);
    }
    Ok(RelativePath {
        elements: Some(elements),
    })
}

/// A browse path from `start` following `path` (node-opcua `makeBrowsePath`).
pub fn make_browse_path(start: impl Into<NodeId>, path: &str) -> Result<BrowsePath, StatusCode> {
    Ok(BrowsePath {
        starting_node: start.into(),
        relative_path: parse_relative_path(path)?,
    })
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

    fn elements(p: &str) -> Vec<RelativePathElement> {
        parse_relative_path(p).unwrap().elements.unwrap()
    }

    #[test]
    fn server_status_state() {
        let e = elements("/Objects/Server.ServerStatus.State");
        assert_eq!(e.len(), 4);
        assert_eq!(e[0].reference_type_id, ReferenceTypeId::HierarchicalReferences);
        assert_eq!(e[0].target_name, QualifiedName::new(0, "Objects"));
        assert!(e[0].include_subtypes && !e[0].is_inverse);
        assert_eq!(e[1].target_name, QualifiedName::new(0, "Server"));
        assert_eq!(e[2].reference_type_id, ReferenceTypeId::Aggregates);
        assert_eq!(e[3].target_name, QualifiedName::new(0, "State"));
    }

    #[test]
    fn namespaces_and_escapes() {
        let e = elements("/2:Block&.Name/3:Truck&/Car.1&:x");
        assert_eq!(e.len(), 3);
        assert_eq!(e[0].target_name, QualifiedName::new(2, "Block.Name"));
        assert_eq!(e[1].target_name, QualifiedName::new(3, "Truck/Car"));
        assert_eq!(e[2].target_name, QualifiedName::new(0, "1:x"));
    }

    #[test]
    fn reference_types() {
        let e = elements("<HasComponent>Foo<#!HasChild>Bar<!HasProperty>2:Baz<i=47>X");
        assert_eq!(e[0].reference_type_id, ReferenceTypeId::HasComponent);
        assert!(e[0].include_subtypes && !e[0].is_inverse);
        assert_eq!(e[1].reference_type_id, ReferenceTypeId::HasChild);
        assert!(!e[1].include_subtypes && e[1].is_inverse);
        assert_eq!(e[2].reference_type_id, ReferenceTypeId::HasProperty);
        assert!(e[2].include_subtypes && e[2].is_inverse);
        assert_eq!(e[2].target_name, QualifiedName::new(2, "Baz"));
        assert_eq!(e[3].reference_type_id, ReferenceTypeId::HasComponent);
    }

    #[test]
    fn trailing_empty_name() {
        let e = elements("/Objects/");
        assert_eq!(e.len(), 2);
        assert_eq!(e[1].target_name, QualifiedName::new(0, ""));
    }

    #[test]
    fn errors() {
        for bad in [
            "",
            "Objects",
            "//Objects",
            "<HasComponent",
            "<>X",
            "/a&",
            "<Unknown>X",
        ] {
            assert!(parse_relative_path(bad).is_err(), "{bad}");
        }
        assert_eq!(
            parse_relative_path("<NoSuchRef>X").unwrap_err(),
            StatusCode::BAD_REFERENCE_TYPE_ID_INVALID
        );
        assert!(parse_relative_path(&"/a".repeat(3000)).is_err());
    }

    #[test]
    fn browse_path() {
        let p = make_browse_path(opcua_rs_types::ObjectId::RootFolder, "/Objects").unwrap();
        assert_eq!(p.starting_node, NodeId::numeric(0, 84));
    }
}
