//! Generation of NodeId, StatusCode and AttributeId constants from the CSV files.

use std::collections::{BTreeMap, BTreeSet};

use crate::Error;
use crate::names::{const_ident, type_ident};

macro_rules! w {
    ($o:expr) => { $o.push('\n') };
    ($o:expr, $($t:tt)*) => {{ $o.push_str(&format!($($t)*)); $o.push('\n'); }};
}

/// Node classes of NodeIds.csv and the Rust type generated for each.
pub const CATEGORIES: &[(&str, &str, &str)] = &[
    ("Object", "ObjectId", "OBJECT_IDS"),
    ("Variable", "VariableId", "VARIABLE_IDS"),
    ("Method", "MethodId", "METHOD_IDS"),
    ("ObjectType", "ObjectTypeId", "OBJECT_TYPE_IDS"),
    ("VariableType", "VariableTypeId", "VARIABLE_TYPE_IDS"),
    ("DataType", "DataTypeId", "DATA_TYPE_IDS"),
    ("ReferenceType", "ReferenceTypeId", "REFERENCE_TYPE_IDS"),
];

/// A row of NodeIds.csv.
#[derive(Debug, Clone)]
pub struct NodeIdRow {
    pub name: String,
    pub id: u32,
    pub class: String,
}

pub fn parse_node_ids(records: &[Vec<String>]) -> Result<Vec<NodeIdRow>, Error> {
    records
        .iter()
        .map(|r| match r.as_slice() {
            [name, id, class, ..] => Ok(NodeIdRow {
                name: name.trim().to_owned(),
                id: id
                    .trim()
                    .parse()
                    .map_err(|_| Error(format!("bad node id {id:?} for {name}")))?,
                class: class.trim().to_owned(),
            }),
            _ => Err(Error(format!("bad NodeIds.csv record {r:?}"))),
        })
        .collect()
}

pub fn node_ids_file(rows: &[NodeIdRow], header: &str) -> Result<String, Error> {
    let mut out = String::new();
    out.push_str(header);
    w!(out, "#![allow(non_upper_case_globals)]");
    w!(out);
    w!(out, "use crate::NodeId;");
    w!(out);
    for (class, ty, table) in CATEGORIES {
        let mut entries: Vec<&NodeIdRow> = rows.iter().filter(|r| r.class == *class).collect();
        entries.sort_by_key(|r| r.id);
        let mut names = BTreeSet::new();
        for (a, b) in entries.iter().zip(entries.iter().skip(1)) {
            if a.id == b.id {
                return Err(Error(format!("duplicate {class} id {}", a.id)));
            }
        }
        w!(out, "crate::ids::define_id_type!(");
        w!(
            out,
            "    /// Well-known namespace 0 `{class}` node ids (from `NodeIds.csv`)."
        );
        w!(out, "    {ty},");
        w!(out, "    {table},");
        w!(out, "    \"{class}\"");
        w!(out, ");");
        w!(out);
        w!(out, "impl {ty} {{");
        for r in &entries {
            let ident = type_ident(&r.name);
            if ident != r.name {
                return Err(Error(format!("node id name {:?} is not an identifier", r.name)));
            }
            if !names.insert(ident.clone()) {
                return Err(Error(format!("duplicate {class} name {ident}")));
            }
            w!(out, "    pub const {ident}: {ty} = {ty}({});", r.id);
        }
        w!(out, "}}");
        w!(out);
        w!(out, "pub(crate) static {table}: &[(u32, &str)] = &[");
        for r in &entries {
            w!(out, "    ({}, \"{}\"),", r.id, r.name);
        }
        w!(out, "];");
        w!(out);
    }
    w!(
        out,
        "/// Resolve the name of a well-known namespace 0 node (`\"ObjectsFolder\"`)."
    );
    w!(out, "pub fn resolve_name(name: &str) -> Option<NodeId> {{");
    w!(out, "    [");
    for (_, _, table) in CATEGORIES {
        w!(out, "        {table},");
    }
    w!(out, "    ]");
    w!(out, "    .iter()");
    w!(out, "    .find_map(|t| t.iter().find(|e| e.1 == name))");
    w!(out, "    .map(|e| NodeId::numeric(0, e.0))");
    w!(out, "}}");
    w!(out);
    w!(
        out,
        "/// Name of a well-known namespace 0 node id (`85` → `\"ObjectsFolder\"`)."
    );
    w!(out, "pub fn name_of(id: u32) -> Option<&'static str> {{");
    w!(out, "    [");
    for (_, _, table) in CATEGORIES {
        w!(out, "        {table},");
    }
    w!(out, "    ]");
    w!(out, "    .iter()");
    w!(
        out,
        "    .find_map(|t| t.binary_search_by_key(&id, |e| e.0).ok().and_then(|i| t.get(i)))"
    );
    w!(out, "    .map(|e| e.1)");
    w!(out, "}}");
    Ok(out)
}

fn rust_str(s: &str) -> String {
    format!("{s:?}")
}

pub fn status_codes_file(records: &[Vec<String>], header: &str) -> Result<String, Error> {
    let mut entries: Vec<(u32, String, String)> = Vec::new();
    for r in records {
        let [name, code, rest @ ..] = r.as_slice() else {
            return Err(Error(format!("bad StatusCode.csv record {r:?}")));
        };
        let code = code.trim();
        let hex = code
            .strip_prefix("0x")
            .ok_or_else(|| Error(format!("bad status code {code}")))?;
        let value = u32::from_str_radix(hex, 16).map_err(|_| Error(format!("bad status code {code}")))?;
        entries.push((
            value,
            name.trim().to_owned(),
            rest.first().cloned().unwrap_or_default(),
        ));
    }
    entries.sort_by_key(|e| e.0);
    for (a, b) in entries.iter().zip(entries.iter().skip(1)) {
        if a.0 == b.0 {
            return Err(Error(format!("duplicate status code 0x{:08X}", a.0)));
        }
    }
    let mut out = String::new();
    out.push_str(header);
    w!(out, "use crate::StatusCode;");
    w!(out);
    w!(out, "impl StatusCode {{");
    let mut consts = BTreeSet::new();
    for (v, name, desc) in &entries {
        let c = const_ident(name);
        if !consts.insert(c.clone()) {
            return Err(Error(format!("duplicate status code constant {c}")));
        }
        w!(out, "    /// `{name}`: {}", desc.trim());
        w!(
            out,
            "    pub const {c}: StatusCode = StatusCode::from_u32(0x{v:08X});"
        );
    }
    w!(out, "}}");
    w!(out);
    w!(out, "/// (code, name, description), sorted by code.");
    w!(out, "pub(crate) static STATUS_CODES: &[(u32, &str, &str)] = &[");
    for (v, name, desc) in &entries {
        w!(
            out,
            "    (0x{v:08X}, {}, {}),",
            rust_str(name),
            rust_str(desc.trim())
        );
    }
    w!(out, "];");
    Ok(out)
}

pub fn attribute_ids_file(records: &[Vec<String>], header: &str) -> Result<String, Error> {
    let mut entries = BTreeMap::new();
    for r in records {
        let [name, id, ..] = r.as_slice() else {
            return Err(Error(format!("bad AttributeIds.csv record {r:?}")));
        };
        let id: u32 = id
            .trim()
            .parse()
            .map_err(|_| Error(format!("bad attribute id {id}")))?;
        if entries.insert(id, type_ident(name.trim())).is_some() {
            return Err(Error(format!("duplicate attribute id {id}")));
        }
    }
    let mut out = String::new();
    out.push_str(header);
    w!(out, "use crate::encoding::EncodingError;");
    w!(out);
    w!(
        out,
        "/// Node attribute ids (Part 6 Annex A, from `AttributeIds.csv`)."
    );
    w!(
        out,
        "#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]"
    );
    w!(out, "#[repr(u32)]");
    w!(out, "pub enum AttributeId {{");
    for (id, name) in &entries {
        w!(out, "    /// `{name}` ({id})");
        w!(out, "    {name} = {id},");
    }
    w!(out, "}}");
    w!(out);
    w!(out, "impl AttributeId {{");
    w!(out, "    /// All attribute ids, in numeric order.");
    w!(out, "    pub const ALL: &'static [AttributeId] = &[");
    for name in entries.values() {
        w!(out, "        AttributeId::{name},");
    }
    w!(out, "    ];");
    w!(out);
    w!(out, "    /// The numeric id.");
    w!(out, "    pub const fn as_u32(self) -> u32 {{ self as u32 }}");
    w!(out);
    w!(out, "    /// The attribute name (`\"Value\"`).");
    w!(out, "    pub const fn name(self) -> &'static str {{");
    w!(out, "        match self {{");
    for name in entries.values() {
        w!(out, "            Self::{name} => \"{name}\",");
    }
    w!(out, "        }}");
    w!(out, "    }}");
    w!(out);
    w!(out, "    /// Look up by name.");
    w!(out, "    pub fn from_name(name: &str) -> Option<Self> {{");
    w!(
        out,
        "        Self::ALL.iter().copied().find(|a| a.name() == name)"
    );
    w!(out, "    }}");
    w!(out, "}}");
    w!(out);
    w!(out, "impl TryFrom<u32> for AttributeId {{");
    w!(out, "    type Error = EncodingError;");
    w!(
        out,
        "    /// Fails for unknown ids (servers answer `BadAttributeIdInvalid`)."
    );
    w!(out, "    fn try_from(v: u32) -> Result<Self, Self::Error> {{");
    w!(out, "        match v {{");
    for (id, name) in &entries {
        w!(out, "            {id} => Ok(Self::{name}),");
    }
    w!(
        out,
        "            _ => Err(EncodingError::InvalidEnumValue {{ type_name: \"AttributeId\", value: v.into() }}),"
    );
    w!(out, "        }}");
    w!(out, "    }}");
    w!(out, "}}");
    w!(out);
    w!(out, "impl From<AttributeId> for u32 {{");
    w!(out, "    fn from(v: AttributeId) -> Self {{ v as u32 }}");
    w!(out, "}}");
    w!(out);
    w!(out, "impl std::fmt::Display for AttributeId {{");
    w!(
        out,
        "    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {{ f.write_str(self.name()) }}"
    );
    w!(out, "}}");
    Ok(out)
}
