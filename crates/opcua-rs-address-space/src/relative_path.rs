//! Text form of relative paths (Part 4 Annex A.2), e.g. `/Objects/Server.ServerStatus.State`
//! (node-opcua `makeRelativePath`).

use opcua_rs_types::{BrowsePath, NodeId, QualifiedName, RelativePath, RelativePathElement, StatusCode};

use crate::address_space::AddressSpace;
use crate::ids;

/// Maximum length of a relative path string.
const MAX_PATH_LEN: usize = 4096;

fn read_name(chars: &[char], i: &mut usize) -> Result<String, StatusCode> {
    let mut out = String::new();
    while let Some(&c) = chars.get(*i) {
        match c {
            '&' => {
                let next = chars.get(*i + 1).ok_or(StatusCode::BAD_BROWSE_NAME_INVALID)?;
                out.push(*next);
                *i += 2;
            }
            '/' | '.' | '<' | '>' => break,
            _ => {
                out.push(c);
                *i += 1;
            }
        }
    }
    Ok(out)
}

fn qualified(s: &str) -> QualifiedName {
    if let Some((ns, name)) = s.split_once(':')
        && let Ok(ns) = ns.parse::<u16>()
    {
        return QualifiedName::new(ns, name);
    }
    QualifiedName::new(0, s)
}

/// Parse a relative path. Reference type names in `<...>` are resolved with
/// [`AddressSpace::reference_type_by_name`]. Errors: `BadBrowseNameInvalid` (syntax),
/// `BadReferenceTypeIdInvalid` (unknown reference type).
pub fn parse_relative_path(space: &AddressSpace, path: &str) -> Result<RelativePath, StatusCode> {
    if path.len() > MAX_PATH_LEN {
        return Err(StatusCode::BAD_BROWSE_NAME_INVALID);
    }
    let chars: Vec<char> = path.chars().collect();
    let mut i = 0;
    let mut elements = Vec::new();
    while let Some(&c) = chars.get(i) {
        i += 1;
        let (reference_type_id, is_inverse, include_subtypes) = match c {
            '/' => (ids::HIERARCHICAL_REFERENCES, false, true),
            '.' => (ids::AGGREGATES, false, true),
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
                let name = read_name(&chars, &mut i)?;
                if chars.get(i) != Some(&'>') {
                    return Err(StatusCode::BAD_BROWSE_NAME_INVALID);
                }
                i += 1;
                let rt = space
                    .reference_type_by_name(&qualified(&name))
                    .ok_or(StatusCode::BAD_REFERENCE_TYPE_ID_INVALID)?;
                (rt, inverse, subtypes)
            }
            _ => return Err(StatusCode::BAD_BROWSE_NAME_INVALID),
        };
        let name = read_name(&chars, &mut i)?;
        elements.push(RelativePathElement {
            reference_type_id,
            is_inverse,
            include_subtypes,
            target_name: qualified(&name),
        });
    }
    Ok(RelativePath {
        elements: Some(elements),
    })
}

impl AddressSpace {
    /// Resolve a textual relative path from `start` (node-opcua
    /// `addressSpace.browsePath(makeBrowsePath(start, path))`), e.g.
    /// `space.resolve_path(&ObjectId::RootFolder.into(), "/Objects/Server.ServerStatus.State")`.
    pub fn resolve_path(&self, start: &NodeId, path: &str) -> Result<Vec<NodeId>, StatusCode> {
        let relative_path = parse_relative_path(self, path)?;
        let r = self.translate_browse_path(&BrowsePath {
            starting_node: start.clone(),
            relative_path,
        });
        r.status_code.ok()?;
        Ok(r.targets
            .unwrap_or_default()
            .into_iter()
            .map(|t| t.target_id.node_id)
            .collect())
    }
}
