//! Rust code generation from UANodeSet files (port of node-opcua
//! `node-opcua-convert-nodeset-to-javascript`).
//!
//! The nodeset and the models it requires are loaded into a standard address space; for
//! every companion namespace one module is produced with:
//!
//! * `NAMESPACE_URI` and the namespace index used by the generated NodeIds
//!   (`namespace_index()` / `set_namespace_index()`, default: the index in the generator's
//!   load order: namespace 0, the required models, the model itself);
//! * a Rust type per DataType: structures (optional fields, unions, subtyped values,
//!   recursive types boxed), enumerations, option sets, aliases of built-in types, with
//!   `BinaryEncode` / `BinaryDecode` and `UaStructure` (when the type has a binary
//!   encoding);
//! * `decode_body()` decoding an extension object body by binary encoding id;
//! * NodeId constants of every node of the namespace (`ids::objects::...`).
//!
//! The generated code needs the `opcua-rs-types` and `bytes` crates.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use opcua_rs_address_space::{AddressSpace, Node, NodeKind, load_nodeset_xml};
use opcua_rs_types::{
    EnumDefinition, Identifier, NodeClass, NodeId, ReferenceTypeId, StructureDefinition, StructureField,
    StructureType,
};

use crate::Error;
// `doc` puts a text on one line: names from a model must not leave their comment
use crate::names::{const_ident, doc, field_ident, type_ident};

macro_rules! w {
    ($o:expr) => { $o.push('\n') };
    ($o:expr, $($t:tt)*) => {{ let _ = write!($o, $($t)*); $o.push('\n'); }};
}

/// Options of [`generate_nodeset`].
#[derive(Debug, Clone, Default)]
pub struct NodesetOptions {
    /// The UANodeSet file to convert.
    pub file: PathBuf,
    /// UANodeSet files of required models (found automatically in `search_dirs` otherwise).
    pub requires: Vec<PathBuf>,
    /// Directories searched for the files of the required models (the directory of `file`
    /// is always searched).
    pub search_dirs: Vec<PathBuf>,
}

/// Header of a UANodeSet file.
#[derive(Debug, Clone)]
struct ModelFile {
    path: PathBuf,
    uri: String,
    required: Vec<String>,
}

fn read(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path).map_err(|e| Error(format!("cannot read {}: {e}", path.display())))
}

/// The value of `attr="..."` in the first element `tag` of the file head.
fn models(xml: &str, path: &Path) -> Result<ModelFile, Error> {
    let head = xml.split("</Models>").next().unwrap_or_default();
    let attr = |s: &str| -> Option<String> {
        let rest = s.split("ModelUri=\"").nth(1)?;
        Some(rest.split('"').next()?.to_owned())
    };
    let mut parts = head.split("<Model ").skip(1);
    let first = parts
        .next()
        .ok_or_else(|| Error(format!("{}: no <Model> element", path.display())))?;
    let uri = attr(first).ok_or_else(|| Error(format!("{}: <Model> without ModelUri", path.display())))?;
    let required = head
        .split("<RequiredModel ")
        .skip(1)
        .filter_map(attr)
        .filter(|u| u != opcua_rs_address_space::OPC_UA_NAMESPACE)
        .collect();
    Ok(ModelFile {
        path: path.to_owned(),
        uri,
        required,
    })
}

/// Module name of a model URI: `http://opcfoundation.org/UA/Machinery/Result/` →
/// `machinery_result`.
pub fn module_name(uri: &str) -> String {
    let trimmed = uri.trim_end_matches('/');
    let path = trimmed
        .split_once("opcfoundation.org/UA/")
        .or_else(|| trimmed.split_once("OPCFoundation.org/UA/"))
        .map(|(_, p)| p.to_owned())
        .unwrap_or_else(|| trimmed.rsplit('/').next().unwrap_or("model").to_owned());
    let mut out = String::new();
    for c in path.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('_') && !out.is_empty() {
            out.push('_');
        }
    }
    let out = out.trim_end_matches('_').to_owned();
    if out.is_empty() || out.starts_with(|c: char| c.is_ascii_digit()) {
        format!("m_{out}")
    } else {
        out
    }
}

/// Resolve the load order: required models first (depth first), then `target`.
fn load_order(opts: &NodesetOptions) -> Result<Vec<ModelFile>, Error> {
    let target = models(&read(&opts.file)?, &opts.file)?;
    let mut candidates: Vec<ModelFile> = Vec::new();
    for p in &opts.requires {
        candidates.push(models(&read(p)?, p)?);
    }
    let mut dirs: Vec<PathBuf> = opts.search_dirs.clone();
    if let Some(d) = opts.file.parent() {
        dirs.push(d.to_owned());
    }
    for d in &dirs {
        let Ok(entries) = std::fs::read_dir(d) else {
            continue;
        };
        let mut files: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x.eq_ignore_ascii_case("xml")))
            .collect();
        files.sort();
        for f in files {
            let Ok(xml) = read(&f) else { continue };
            if let Ok(m) = models(&xml, &f)
                && !candidates.iter().any(|c| c.uri == m.uri)
            {
                candidates.push(m);
            }
        }
    }
    let mut order: Vec<ModelFile> = Vec::new();
    fn visit(
        m: &ModelFile,
        cands: &[ModelFile],
        order: &mut Vec<ModelFile>,
        depth: usize,
    ) -> Result<(), Error> {
        if depth > 32 {
            return Err(Error("model requirements too deep (cycle?)".into()));
        }
        if order.iter().any(|o| o.uri == m.uri) {
            return Ok(());
        }
        for r in &m.required {
            let dep = cands
                .iter()
                .find(|c| &c.uri == r)
                .ok_or_else(|| Error(format!("required model {r} not found (use --require <file.xml>)")))?;
            visit(dep, cands, order, depth + 1)?;
        }
        order.push(m.clone());
        Ok(())
    }
    visit(&target, &candidates, &mut order, 0)?;
    Ok(order)
}

/// How a field type is encoded.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Ty {
    /// A Rust type encoded inline (built-in, enum, option set, structure).
    Inline {
        rust: String,
        /// A structure generated by this run (for recursion detection).
        structure: Option<NodeId>,
    },
}

struct Gen<'a> {
    space: &'a AddressSpace,
    /// namespace index -> module name (companion namespaces generated by this run)
    modules: BTreeMap<u16, String>,
}

fn builtin(n: u32) -> Option<&'static str> {
    Some(match n {
        1 => "bool",
        2 => "i8",
        3 => "u8",
        4 => "i16",
        5 => "u16",
        6 => "i32",
        7 => "u32",
        8 => "i64",
        9 => "u64",
        10 => "f32",
        11 => "f64",
        12 => "ua::UaString",
        13 => "ua::DateTime",
        14 => "ua::Guid",
        15 => "ua::ByteString",
        16 => "ua::XmlElement",
        17 => "ua::NodeId",
        18 => "ua::ExpandedNodeId",
        19 => "ua::StatusCode",
        20 => "ua::QualifiedName",
        21 => "ua::LocalizedText",
        22 => "ua::ExtensionObject",
        23 => "ua::DataValue",
        24 => "ua::Variant",
        25 => "ua::DiagnosticInfo",
        _ => return None,
    })
}

/// A field identifier from any field name (`N/S Hemisphere` -> `n_s_hemisphere`).
fn field_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let ident = field_ident(cleaned.trim_matches('_'));
    if ident.is_empty() { "field".into() } else { ident }
}

fn sanitize_doc(text: &str) -> String {
    doc(text)
        .replace('`', "'")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('[', "\\[")
        .replace(']', "\\]")
}

fn id_expr(id: &NodeId, ns_expr: &str) -> Result<String, Error> {
    Ok(match &id.identifier {
        Identifier::Numeric(n) => format!("ua::NodeId::numeric({ns_expr}, {n})"),
        Identifier::String(s) => format!("ua::NodeId::string({ns_expr}, {:?})", s.as_str()),
        _ => return Err(Error(format!("unsupported NodeId identifier {id}"))),
    })
}

impl Gen<'_> {
    fn node(&self, id: &NodeId) -> Option<&Node> {
        self.space.find_node(id)
    }

    fn is_abstract(&self, id: &NodeId) -> bool {
        matches!(self.node(id).map(|n| &n.kind), Some(NodeKind::DataType(d)) if d.is_abstract)
    }

    fn definition(&self, id: &NodeId) -> (Option<&StructureDefinition>, Option<&EnumDefinition>) {
        let def = self
            .node(id)
            .and_then(Node::as_data_type)
            .and_then(|d| d.definition.as_ref());
        (
            def.and_then(|d| d.inner_as::<StructureDefinition>()),
            def.and_then(|d| d.inner_as::<EnumDefinition>()),
        )
    }

    fn ident(&self, id: &NodeId) -> String {
        self.node(id)
            .map(|n| type_ident(n.browse_name.name.as_str()))
            .unwrap_or_else(|| "Unknown".into())
    }

    /// Rust path of a type generated in a module, seen from module `ns`.
    fn path(&self, id: &NodeId, ns: u16) -> Result<String, Error> {
        let ident = self.ident(id);
        if id.namespace == 0 {
            return Ok(format!("ua::{ident}"));
        }
        if id.namespace == ns {
            return Ok(ident);
        }
        let m = self
            .modules
            .get(&id.namespace)
            .ok_or_else(|| Error(format!("data type {id} of a model that is not generated")))?;
        Ok(format!("super::{m}::{ident}"))
    }

    fn is_struct_subtype(&self, id: &NodeId) -> bool {
        self.space.is_subtype_of(id, &NodeId::numeric(0, 22))
    }

    fn is_enum(&self, id: &NodeId) -> bool {
        self.space.is_subtype_of(id, &NodeId::numeric(0, 29))
    }

    /// The type of a field of data type `dt` in module `ns`.
    fn field_type(&self, dt: &NodeId, ns: u16) -> Result<Ty, Error> {
        let inline = |rust: String| Ty::Inline {
            rust,
            structure: None,
        };
        if let Some(n) = dt.as_ns0_numeric() {
            match n {
                22 => return Ok(inline("ua::ExtensionObject".into())),
                24 | 26 | 27 | 28 => return Ok(inline("ua::Variant".into())),
                29 => return Ok(inline("i32".into())),
                _ => {
                    if let Some(b) = builtin(n) {
                        return Ok(inline(b.into()));
                    }
                }
            }
        }
        if self.node(dt).is_none() {
            return Err(Error(format!("unknown data type {dt}")));
        }
        let (s, e) = self.definition(dt);
        if self.is_struct_subtype(dt) {
            if self.is_abstract(dt) {
                return Ok(inline("ua::ExtensionObject".into()));
            }
            if e.is_some() {
                // structure based option set (OptionSet subtype)
                return Ok(inline("ua::OptionSet".into()));
            }
            if s.is_none() && dt.namespace != 0 {
                return Ok(inline("ua::ExtensionObject".into()));
            }
            return Ok(Ty::Inline {
                rust: self.path(dt, ns)?,
                structure: (dt.namespace != 0).then(|| dt.clone()),
            });
        }
        if self.is_enum(dt) {
            if e.is_some() {
                return Ok(inline(self.path(dt, ns)?));
            }
            return Ok(inline("i32".into()));
        }
        if e.is_some() {
            // option set over an unsigned integer
            return Ok(inline(self.path(dt, ns)?));
        }
        // simple subtype: the encoding of the built-in base
        let mut cur = dt.clone();
        for _ in 0..64 {
            if let Some(n) = cur.as_ns0_numeric()
                && n <= 29
            {
                return self.field_type(&cur, ns);
            }
            cur = self
                .space
                .supertype(&cur)
                .cloned()
                .ok_or_else(|| Error(format!("cannot resolve the encoding of {dt}")))?;
        }
        Err(Error(format!("data type hierarchy too deep for {dt}")))
    }

    /// `true` if structure `from` reaches `target` through fields (scalar only when
    /// `scalar_only`).
    fn reaches(
        &self,
        from: &NodeId,
        target: &NodeId,
        scalar_only: bool,
        seen: &mut BTreeSet<NodeId>,
    ) -> bool {
        if !seen.insert(from.clone()) {
            return false;
        }
        let Some(def) = self.definition(from).0 else {
            return false;
        };
        def.fields.iter().flatten().any(|f| {
            if scalar_only && (f.value_rank >= 0 || f.is_optional) {
                return false;
            }
            let Ok(Ty::Inline {
                structure: Some(t), ..
            }) = self.field_type(&f.data_type, from.namespace)
            else {
                return false;
            };
            &t == target || self.reaches(&t, target, scalar_only, seen)
        })
    }

    fn doc(&self, out: &mut String, id: &NodeId, fallback: &str) {
        match self.node(id).map(|n| n.description.text.as_str()) {
            Some(d) if !d.trim().is_empty() => w!(out, "/// {}", sanitize_doc(d)),
            _ => w!(out, "/// {fallback}"),
        }
    }

    fn emit_enum(&self, out: &mut String, id: &NodeId, def: &EnumDefinition) -> Result<(), Error> {
        let name = self.ident(id);
        let fields = def.fields.as_deref().unwrap_or_default();
        if fields.is_empty() {
            self.doc(out, id, &format!("Enumeration `{name}` (no value defined)."));
            w!(out, "pub type {name} = i32;");
            w!(out);
            return Ok(());
        }
        let mut variants: Vec<(String, i32, String)> = Vec::new();
        let mut used = BTreeSet::new();
        for f in fields {
            let v = i32::try_from(f.value)
                .map_err(|_| Error(format!("{name}: value {} out of range", f.value)))?;
            if variants.iter().any(|x| x.1 == v) {
                continue; // duplicate value
            }
            let mut ident = type_ident(f.name.as_str());
            if ident.is_empty() {
                ident = format!("V{v}");
            }
            while !used.insert(ident.clone()) {
                ident.push('_');
            }
            variants.push((ident, v, doc(f.name.as_str())));
        }
        self.doc(out, id, &format!("Enumeration `{name}`."));
        w!(
            out,
            "#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]"
        );
        w!(out, "#[repr(i32)]");
        w!(out, "pub enum {name} {{");
        for (i, (ident, v, n)) in variants.iter().enumerate() {
            w!(out, "    /// `{n}` ({v})");
            if i == 0 {
                w!(out, "    #[default]");
            }
            w!(out, "    {ident} = {v},");
        }
        w!(out, "}}");
        w!(out);
        w!(out, "impl TryFrom<i32> for {name} {{");
        w!(out, "    type Error = ua::EncodingError;");
        w!(
            out,
            "    fn try_from(v: i32) -> Result<Self, ua::EncodingError> {{"
        );
        w!(out, "        match v {{");
        for (ident, v, _) in &variants {
            w!(out, "            {v} => Ok(Self::{ident}),");
        }
        w!(
            out,
            "            _ => Err(ua::EncodingError::InvalidEnumValue {{ type_name: \"{name}\", value: v.into() }}),"
        );
        w!(out, "        }}");
        w!(out, "    }}");
        w!(out, "}}");
        w!(out);
        w!(out, "impl ua::BinaryEncode for {name} {{");
        w!(out, "    fn byte_len(&self) -> usize {{ 4 }}");
        w!(
            out,
            "    fn encode<B: BufMut + ?Sized>(&self, buf: &mut B) -> ua::EncodingResult<()> {{ (*self as i32).encode(buf) }}"
        );
        w!(out, "}}");
        w!(out);
        w!(out, "impl ua::BinaryDecode for {name} {{");
        w!(
            out,
            "    fn decode(dec: &mut ua::Decoder<'_>) -> ua::EncodingResult<Self> {{ Self::try_from(i32::decode(dec)?) }}"
        );
        w!(out, "}}");
        w!(out);
        Ok(())
    }

    fn emit_option_set(&self, out: &mut String, id: &NodeId, def: &EnumDefinition) -> Result<(), Error> {
        let name = self.ident(id);
        let mut cur = id.clone();
        let mut base = None;
        for _ in 0..64 {
            if let Some(n) = cur.as_ns0_numeric()
                && n <= 29
            {
                base = Some(n);
                break;
            }
            match self.space.supertype(&cur) {
                Some(p) => cur = p.clone(),
                None => break,
            }
        }
        let int = match base {
            Some(3) => "u8",
            Some(5) => "u16",
            Some(7) => "u32",
            Some(9) => "u64",
            _ => return Err(Error(format!("option set {name} over an unsupported base type"))),
        };
        let bits = match int {
            "u8" => 8,
            "u16" => 16,
            "u32" => 32,
            _ => 64,
        };
        self.doc(out, id, &format!("Option set `{name}` (bit mask)."));
        w!(
            out,
            "#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]"
        );
        w!(out, "pub struct {name}(pub {int});");
        w!(out);
        w!(out, "impl {name} {{");
        let mut used = BTreeSet::new();
        for f in def.fields.iter().flatten() {
            if f.value < 0 || f.value >= bits {
                continue;
            }
            let mut c = const_ident(&type_ident(f.name.as_str()));
            while !used.insert(c.clone()) {
                c.push('_');
            }
            w!(out, "    /// `{}` (bit {})", doc(f.name.as_str()), f.value);
            w!(out, "    pub const {c}: Self = Self(1 << {});", f.value);
        }
        w!(out, "    /// `true` if all bits of `other` are set.");
        w!(
            out,
            "    pub const fn contains(self, other: Self) -> bool {{ self.0 & other.0 == other.0 }}"
        );
        w!(out, "}}");
        w!(out);
        w!(out, "impl std::ops::BitOr for {name} {{");
        w!(out, "    type Output = Self;");
        w!(
            out,
            "    fn bitor(self, rhs: Self) -> Self {{ Self(self.0 | rhs.0) }}"
        );
        w!(out, "}}");
        w!(out);
        w!(out, "impl ua::BinaryEncode for {name} {{");
        w!(out, "    fn byte_len(&self) -> usize {{ self.0.byte_len() }}");
        w!(
            out,
            "    fn encode<B: BufMut + ?Sized>(&self, buf: &mut B) -> ua::EncodingResult<()> {{ self.0.encode(buf) }}"
        );
        w!(out, "}}");
        w!(out);
        w!(out, "impl ua::BinaryDecode for {name} {{");
        w!(
            out,
            "    fn decode(dec: &mut ua::Decoder<'_>) -> ua::EncodingResult<Self> {{ Ok(Self({int}::decode(dec)?)) }}"
        );
        w!(out, "}}");
        w!(out);
        Ok(())
    }

    /// Rust type, boxed flag and "nested decode" flag of a structure field.
    fn field_rust(
        &self,
        owner: &NodeId,
        f: &StructureField,
        subtyped: bool,
        ns: u16,
    ) -> Result<(String, bool, bool), Error> {
        if f.value_rank > 1 {
            return Err(Error(format!(
                "field {}: multi-dimensional arrays are not supported",
                f.name.as_str()
            )));
        }
        let Ty::Inline { rust, structure } = self.field_type(&f.data_type, ns)?;
        let (rust, structure) = if subtyped {
            match structure {
                Some(_) => ("ua::ExtensionObject".to_owned(), None),
                None if self.is_struct_subtype(&f.data_type) => ("ua::ExtensionObject".to_owned(), None),
                None => ("ua::Variant".to_owned(), None),
            }
        } else {
            (rust, structure)
        };
        let boxed = f.value_rank < 0
            && structure
                .as_ref()
                .is_some_and(|t| t == owner || self.reaches(t, owner, true, &mut BTreeSet::new()));
        let nested = structure.is_some();
        Ok((rust, boxed, nested))
    }

    fn emit_struct(
        &self,
        out: &mut String,
        id: &NodeId,
        def: &StructureDefinition,
        ns: u16,
    ) -> Result<(), Error> {
        let name = self.ident(id);
        let fields = def.fields.as_deref().unwrap_or_default();
        let dec_expr = |nested: bool| {
            if nested {
                "dec.with_nested(ua::BinaryDecode::decode)?"
            } else {
                "dec.decode()?"
            }
        };
        match def.structure_type {
            StructureType::Union | StructureType::UnionWithSubtypedValues => {
                let subtyped_union = def.structure_type == StructureType::UnionWithSubtypedValues;
                let mut arms = Vec::new();
                let mut used = BTreeSet::new();
                for (i, f) in fields.iter().enumerate() {
                    let (rust, boxed, nested) =
                        self.field_rust(id, f, subtyped_union && f.is_optional, ns)?;
                    let t = if f.value_rank >= 0 {
                        format!("Vec<{rust}>")
                    } else if boxed {
                        format!("Box<{rust}>")
                    } else {
                        rust
                    };
                    let mut v = type_ident(f.name.as_str());
                    if v == "Null" || v.is_empty() {
                        v.push('_');
                    }
                    while !used.insert(v.clone()) {
                        v.push('_');
                    }
                    arms.push((v, t, i + 1, nested, f.value_rank >= 0));
                }
                self.doc(out, id, &format!("Union `{name}`."));
                w!(out, "#[derive(Debug, Clone, PartialEq, Default)]");
                w!(out, "pub enum {name} {{");
                w!(out, "    /// No field selected (switch value 0).");
                w!(out, "    #[default]");
                w!(out, "    Null,");
                for (v, t, sw, _, _) in &arms {
                    w!(out, "    /// Switch value {sw}.");
                    w!(out, "    {v}({t}),");
                }
                w!(out, "}}");
                w!(out);
                w!(out, "impl ua::BinaryEncode for {name} {{");
                w!(out, "    fn byte_len(&self) -> usize {{");
                w!(out, "        4 + match self {{");
                w!(out, "            Self::Null => 0,");
                for (v, _, _, _, array) in &arms {
                    if *array {
                        w!(
                            out,
                            "            Self::{v}(v) => ua::encoding::array_byte_len(v),"
                        );
                    } else {
                        w!(out, "            Self::{v}(v) => v.byte_len(),");
                    }
                }
                w!(out, "        }}");
                w!(out, "    }}");
                w!(
                    out,
                    "    fn encode<B: BufMut + ?Sized>(&self, buf: &mut B) -> ua::EncodingResult<()> {{"
                );
                w!(out, "        match self {{");
                w!(out, "            Self::Null => 0u32.encode(buf),");
                for (v, _, sw, _, array) in &arms {
                    if *array {
                        w!(
                            out,
                            "            Self::{v}(v) => {{ {sw}u32.encode(buf)?; ua::encoding::encode_array(v, buf) }}"
                        );
                    } else {
                        w!(
                            out,
                            "            Self::{v}(v) => {{ {sw}u32.encode(buf)?; v.encode(buf) }}"
                        );
                    }
                }
                w!(out, "        }}");
                w!(out, "    }}");
                w!(out, "}}");
                w!(out);
                w!(out, "impl ua::BinaryDecode for {name} {{");
                w!(
                    out,
                    "    fn decode(dec: &mut ua::Decoder<'_>) -> ua::EncodingResult<Self> {{"
                );
                w!(out, "        Ok(match u32::decode(dec)? {{");
                w!(out, "            0 => Self::Null,");
                for (v, _, sw, nested, array) in &arms {
                    if *array {
                        w!(
                            out,
                            "            {sw} => Self::{v}(dec.with_nested(ua::encoding::decode_array)?.unwrap_or_default()),"
                        );
                    } else {
                        w!(out, "            {sw} => Self::{v}({}),", dec_expr(*nested));
                    }
                }
                w!(
                    out,
                    "            _ => return Err(ua::EncodingError::InvalidData(\"unknown union switch value\")),"
                );
                w!(out, "        }})");
                w!(out, "    }}");
                w!(out, "}}");
                w!(out);
            }
            _ => {
                let optional = def.structure_type == StructureType::StructureWithOptionalFields;
                let subtyped = def.structure_type == StructureType::StructureWithSubtypedValues;
                // (ident, type, optional bit, nested)
                let mut fields_gen = Vec::new();
                let mut used = BTreeSet::new();
                let mut bit = 0u32;
                for f in fields {
                    let (rust, boxed, nested) = self.field_rust(id, f, subtyped && f.is_optional, ns)?;
                    let opt_bit = if optional && f.is_optional {
                        let b = bit;
                        bit += 1;
                        Some(b)
                    } else {
                        None
                    };
                    if boxed && opt_bit.is_none() {
                        return Err(Error(format!(
                            "{name}.{}: mandatory recursive field cannot be encoded",
                            f.name.as_str()
                        )));
                    }
                    let base = if f.value_rank >= 0 {
                        if opt_bit.is_some() {
                            format!("Vec<{rust}>")
                        } else {
                            format!("Option<Vec<{rust}>>")
                        }
                    } else if boxed {
                        format!("Box<{rust}>")
                    } else {
                        rust
                    };
                    let t = if opt_bit.is_some() {
                        format!("Option<{base}>")
                    } else {
                        base
                    };
                    let mut ident = field_name(f.name.as_str());
                    while !used.insert(ident.clone()) {
                        ident.push('_');
                    }
                    fields_gen.push((
                        ident,
                        t,
                        opt_bit,
                        nested,
                        f.value_rank >= 0,
                        f.name.as_str().to_owned(),
                    ));
                }
                if bit > 32 {
                    return Err(Error(format!("{name}: more than 32 optional fields")));
                }
                self.doc(out, id, &format!("Structure `{name}`."));
                w!(out, "#[derive(Debug, Clone, PartialEq, Default)]");
                w!(out, "pub struct {name} {{");
                for (ident, t, _, _, _, original) in &fields_gen {
                    w!(out, "    /// `{}`", doc(original));
                    w!(out, "    pub {ident}: {t},");
                }
                w!(out, "}}");
                w!(out);
                w!(out, "impl ua::BinaryEncode for {name} {{");
                w!(out, "    fn byte_len(&self) -> usize {{");
                let mut terms: Vec<String> = Vec::new();
                if optional {
                    terms.push("4".into());
                }
                for (ident, _, opt, _, array, _) in &fields_gen {
                    match (opt, array) {
                        (Some(_), true) => terms.push(format!(
                            "self.{ident}.as_ref().map_or(0, |v| ua::encoding::array_byte_len(v))"
                        )),
                        (Some(_), false) => {
                            terms.push(format!("self.{ident}.as_ref().map_or(0, |v| v.byte_len())"))
                        }
                        (None, _) => terms.push(format!("self.{ident}.byte_len()")),
                    }
                }
                if terms.is_empty() {
                    terms.push("0".into());
                }
                w!(out, "        {}", terms.join(" + "));
                w!(out, "    }}");
                let buf = if fields_gen.is_empty() && !optional {
                    "_buf"
                } else {
                    "buf"
                };
                w!(
                    out,
                    "    fn encode<B: BufMut + ?Sized>(&self, {buf}: &mut B) -> ua::EncodingResult<()> {{"
                );
                if optional {
                    w!(out, "        let mut mask: u32 = 0;");
                    for (ident, _, opt, _, _, _) in &fields_gen {
                        if let Some(b) = opt {
                            w!(out, "        if self.{ident}.is_some() {{ mask |= 1 << {b}; }}");
                        }
                    }
                    w!(out, "        mask.encode(buf)?;");
                }
                for (ident, _, opt, _, array, _) in &fields_gen {
                    match (opt, array) {
                        (Some(_), true) => {
                            w!(
                                out,
                                "        if let Some(v) = &self.{ident} {{ ua::encoding::encode_array(v, buf)?; }}"
                            )
                        }
                        (Some(_), false) => w!(
                            out,
                            "        if let Some(v) = &self.{ident} {{ v.encode(buf)?; }}"
                        ),
                        (None, _) => w!(out, "        self.{ident}.encode(buf)?;"),
                    }
                }
                w!(out, "        Ok(())");
                w!(out, "    }}");
                w!(out, "}}");
                w!(out);
                w!(out, "impl ua::BinaryDecode for {name} {{");
                let dec = if fields_gen.is_empty() && !optional {
                    "_dec"
                } else {
                    "dec"
                };
                w!(
                    out,
                    "    fn decode({dec}: &mut ua::Decoder<'_>) -> ua::EncodingResult<Self> {{"
                );
                if optional {
                    w!(out, "        let mask = u32::decode(dec)?;");
                }
                for (ident, _, opt, nested, array, _) in &fields_gen {
                    let value = match (array, nested) {
                        (true, true) => "dec.with_nested(ua::encoding::decode_array)?".to_owned(),
                        (true, false) => "ua::encoding::decode_array(dec)?".to_owned(),
                        (false, n) => dec_expr(*n).to_owned(),
                    };
                    match opt {
                        Some(b) if *array => w!(
                            out,
                            "        let {ident} = if mask & (1 << {b}) != 0 {{ Some({value}.unwrap_or_default()) }} else {{ None }};"
                        ),
                        Some(b) => w!(
                            out,
                            "        let {ident} = if mask & (1 << {b}) != 0 {{ Some({value}) }} else {{ None }};"
                        ),
                        None => w!(out, "        let {ident} = {value};"),
                    }
                }
                let names: Vec<&str> = fields_gen.iter().map(|g| g.0.as_str()).collect();
                w!(out, "        Ok(Self {{ {} }})", names.join(", "));
                w!(out, "    }}");
                w!(out, "}}");
                w!(out);
            }
        }
        if let Some(enc) = self.space.binary_encoding_of(id) {
            let ns_of = |n: &NodeId| -> String {
                if n.namespace == 0 {
                    "0".into()
                } else if n.namespace == ns {
                    "namespace_index()".into()
                } else {
                    match self.modules.get(&n.namespace) {
                        Some(m) => format!("super::{m}::namespace_index()"),
                        None => n.namespace.to_string(),
                    }
                }
            };
            let browse = self
                .node(id)
                .map(|n| n.browse_name.name.as_str().to_owned())
                .unwrap_or_default();
            w!(out, "impl ua::UaStructure for {name} {{");
            w!(out, "    const TYPE_NAME: &'static str = {browse:?};");
            w!(
                out,
                "    fn data_type_id() -> ua::NodeId {{ {} }}",
                id_expr(id, &ns_of(id))?
            );
            w!(
                out,
                "    fn binary_encoding_id() -> ua::NodeId {{ {} }}",
                id_expr(enc, &ns_of(enc))?
            );
            w!(out, "}}");
            w!(out);
        }
        Ok(())
    }

    /// Generate the module of namespace `ns`.
    fn module(&self, ns: u16, uri: &str, source: &str) -> Result<(String, Vec<String>), Error> {
        let mut warnings = Vec::new();
        let mut out = String::new();
        w!(
            out,
            "// This file is generated by opcua-rs-codegen from {}.",
            doc(source)
        );
        w!(
            out,
            "// Do not edit: run `cargo run -p opcua-rs-codegen -- nodeset <file> --out <dir>`."
        );
        w!(out);
        w!(out, "//! Model `{}`.", doc(uri));
        w!(out);
        w!(
            out,
            "#![allow(unused_imports, clippy::all, non_camel_case_types, dead_code)]"
        );
        w!(out);
        w!(out, "use bytes::BufMut;");
        w!(out, "use opcua_rs_types as ua;");
        w!(out, "use ua::{{BinaryDecode as _, BinaryEncode as _}};");
        w!(out);
        w!(out, "/// The namespace URI of the model.");
        w!(out, "pub const NAMESPACE_URI: &str = {uri:?};");
        w!(out);
        w!(
            out,
            "/// Namespace index used by the generated NodeIds by default."
        );
        w!(out, "pub const DEFAULT_NAMESPACE_INDEX: u16 = {ns};");
        w!(out);
        w!(
            out,
            "static NAMESPACE_INDEX: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new({ns});"
        );
        w!(out);
        w!(
            out,
            "/// The namespace index of the model in the address space or session in use."
        );
        w!(
            out,
            "pub fn namespace_index() -> u16 {{ NAMESPACE_INDEX.load(std::sync::atomic::Ordering::Relaxed) }}"
        );
        w!(out);
        w!(
            out,
            "/// Set the namespace index of the model (after loading it, or from the server's"
        );
        w!(out, "/// NamespaceArray on the client side).");
        w!(
            out,
            "pub fn set_namespace_index(index: u16) {{ NAMESPACE_INDEX.store(index, std::sync::atomic::Ordering::Relaxed) }}"
        );
        w!(out);

        let mut data_types: Vec<&Node> = self
            .space
            .nodes()
            .filter(|n| n.node_id.namespace == ns && n.node_class() == NodeClass::DataType)
            .collect();
        data_types.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        let mut structures: Vec<NodeId> = Vec::new();
        for n in &data_types {
            let id = &n.node_id;
            let mut code = String::new();
            let (s, e) = self.definition(id);
            let result = if self.is_struct_subtype(id) {
                match (s, e) {
                    (_, Some(_)) => {
                        self.doc(&mut code, id, "Option set structure.");
                        w!(code, "pub type {} = ua::OptionSet;", self.ident(id));
                        w!(code);
                        Ok(())
                    }
                    (Some(def), None) if !self.is_abstract(id) => {
                        let r = self.emit_struct(&mut code, id, def, ns);
                        if r.is_ok() && self.space.binary_encoding_of(id).is_some() {
                            structures.push(id.clone());
                        }
                        r
                    }
                    _ => Ok(()), // abstract: encoded as ExtensionObject
                }
            } else if self.is_enum(id) {
                match e {
                    Some(def) => self.emit_enum(&mut code, id, def),
                    None => {
                        self.doc(&mut code, id, "Enumeration without definition.");
                        w!(code, "pub type {} = i32;", self.ident(id));
                        w!(code);
                        Ok(())
                    }
                }
            } else if let Some(def) = e {
                self.emit_option_set(&mut code, id, def)
            } else {
                // alias of a built-in type
                match self.field_type(id, ns) {
                    Ok(Ty::Inline { rust, .. }) if !self.is_abstract(id) => {
                        self.doc(&mut code, id, "Simple data type.");
                        w!(code, "pub type {} = {rust};", self.ident(id));
                        w!(code);
                        Ok(())
                    }
                    Ok(_) => Ok(()),
                    Err(e) => Err(e),
                }
            };
            match result {
                Ok(()) => out.push_str(&code),
                Err(e) => {
                    warnings.push(format!("{} ({id}) skipped: {e}", self.ident(id)));
                    w!(out, "// {} ({id}) is not generated: {}", self.ident(id), e.0);
                    w!(out);
                }
            }
        }

        // decoding by encoding id
        w!(
            out,
            "fn boxed<T: ua::UaStructure>(dec: &mut ua::Decoder<'_>) -> ua::EncodingResult<Box<dyn ua::DynEncodable>> {{"
        );
        w!(
            out,
            "    T::decode(dec).map(|v| Box::new(v) as Box<dyn ua::DynEncodable>)"
        );
        w!(out, "}}");
        w!(out);
        w!(
            out,
            "/// Decode the body of an extension object whose type id is `encoding_id`, the binary"
        );
        w!(
            out,
            "/// encoding of a structure of this model (`None` for other ids)."
        );
        w!(
            out,
            "pub fn decode_body(encoding_id: &ua::NodeId, dec: &mut ua::Decoder<'_>) -> Option<ua::EncodingResult<Box<dyn ua::DynEncodable>>> {{"
        );

        let mut numeric: Vec<(u32, String)> = Vec::new();
        let mut strings: Vec<(String, String)> = Vec::new();
        for id in &structures {
            if let Some(enc) = self.space.binary_encoding_of(id)
                && enc.namespace == ns
            {
                match &enc.identifier {
                    Identifier::Numeric(n) => numeric.push((*n, self.ident(id))),
                    Identifier::String(s) => strings.push((s.as_str().to_owned(), self.ident(id))),
                    _ => {}
                }
            }
        }
        numeric.sort();
        strings.sort();
        if numeric.is_empty() && strings.is_empty() {
            w!(out, "    let _ = (encoding_id, dec);");
            w!(out, "    None");
        } else {
            w!(
                out,
                "    if encoding_id.namespace != namespace_index() {{ return None; }}"
            );
            w!(out, "    Some(match &encoding_id.identifier {{");
            for (n, t) in &numeric {
                w!(out, "        ua::Identifier::Numeric({n}) => boxed::<{t}>(dec),");
            }
            for (s, t) in &strings {
                w!(
                    out,
                    "        ua::Identifier::String(s) if s.as_str() == {s:?} => boxed::<{t}>(dec),"
                );
            }
            w!(out, "        _ => return None,");
            w!(out, "    }})");
        }
        w!(out, "}}");
        w!(out);
        w!(
            out,
            "/// The default value of every structure of the model with a binary encoding (tests)."
        );
        w!(out, "#[doc(hidden)]");
        w!(
            out,
            "pub fn default_values() -> Vec<Box<dyn ua::DynEncodable>> {{"
        );
        w!(out, "    vec![");
        for id in &structures {
            w!(out, "        Box::new({}::default()),", self.ident(id));
        }
        w!(out, "    ]");
        w!(out, "}}");
        w!(out);
        out.push_str(&self.ids_module(ns));
        Ok((out, warnings))
    }

    /// Symbolic name of a node (NodeIds.csv style: `Type_Child_Grandchild`).
    fn symbolic_name(&self, n: &Node, names: &HashMap<NodeId, String>) -> String {
        let own = n.browse_name.name.as_str().replace(' ', "");
        if matches!(
            n.node_class(),
            NodeClass::ObjectType | NodeClass::VariableType | NodeClass::DataType | NodeClass::ReferenceType
        ) {
            return own;
        }
        let has_encoding = ReferenceTypeId::HasEncoding.node_id();
        if let Some(dt) = n.inverse_targets(has_encoding).next() {
            let base = names.get(dt).cloned().unwrap_or_else(|| self.ident(dt));
            return format!("{base}_Encoding_{own}");
        }
        let parent = n
            .references
            .iter()
            .filter(|r| {
                !r.is_forward
                    && r.target.namespace != 0
                    && self.space.is_subtype_of(
                        &r.reference_type,
                        &ReferenceTypeId::HierarchicalReferences.node_id(),
                    )
            })
            .map(|r| &r.target)
            .next();
        match parent.and_then(|p| names.get(p)) {
            Some(p) => format!("{p}_{own}"),
            None => own,
        }
    }

    fn ids_module(&self, ns: u16) -> String {
        let mut nodes: Vec<&Node> = self.space.nodes().filter(|n| n.node_id.namespace == ns).collect();
        nodes.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        // names, parents first (iterate until stable, bounded)
        let mut names: HashMap<NodeId, String> = HashMap::new();
        for _ in 0..16 {
            let mut changed = false;
            for n in &nodes {
                let name = self.symbolic_name(n, &names);
                if names.get(&n.node_id) != Some(&name) {
                    names.insert(n.node_id.clone(), name);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        let mut out = String::new();
        w!(
            out,
            "/// NodeId identifiers of the nodes of the model, by node class (namespace"
        );
        w!(out, "/// [`namespace_index`]).");
        w!(out, "pub mod ids {{");
        let classes = [
            (NodeClass::DataType, "data_types"),
            (NodeClass::ObjectType, "object_types"),
            (NodeClass::VariableType, "variable_types"),
            (NodeClass::ReferenceType, "reference_types"),
            (NodeClass::Object, "objects"),
            (NodeClass::Variable, "variables"),
            (NodeClass::Method, "methods"),
            (NodeClass::View, "views"),
        ];
        for (class, module) in classes {
            let members: Vec<&&Node> = nodes.iter().filter(|n| n.node_class() == class).collect();
            if members.is_empty() {
                continue;
            }
            w!(out, "    /// {class:?} nodes.");
            w!(out, "    pub mod {module} {{");
            let mut used = BTreeSet::new();
            for n in members {
                let base = const_ident(names.get(&n.node_id).map(String::as_str).unwrap_or("Node"));
                let base: String = base
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                let base = if base.is_empty() || base.starts_with(|c: char| c.is_ascii_digit()) {
                    format!("N_{base}")
                } else {
                    base
                };
                let mut c = base.clone();
                let mut k = 2;
                while !used.insert(c.clone()) {
                    c = format!("{base}_{k}");
                    k += 1;
                }
                match &n.node_id.identifier {
                    Identifier::Numeric(v) => w!(out, "        pub const {c}: u32 = {v};"),
                    Identifier::String(s) => w!(out, "        pub const {c}: &str = {:?};", s.as_str()),
                    _ => {}
                }
            }
            w!(out, "    }}");
        }
        w!(out, "}}");
        out
    }
}

/// Generated files `(file name, content)` (`mod.rs` last) and warnings (data types that
/// could not be generated).
pub type GeneratedNodeset = (Vec<(String, String)>, Vec<String>);

/// Generate the modules of a nodeset and of the models it requires. Deterministic.
pub fn generate_nodeset(
    opts: &NodesetOptions,
    rustfmt_config_dir: Option<&Path>,
) -> Result<GeneratedNodeset, Error> {
    let order = load_order(opts)?;
    let mut space =
        AddressSpace::new_standard().map_err(|e| Error(format!("standard address space: {e}")))?;
    for m in &order {
        let xml = read(&m.path)?;
        load_nodeset_xml(&mut space, &xml).map_err(|e| Error(format!("{}: {e}", m.path.display())))?;
    }
    let mut modules = BTreeMap::new();
    let mut used = BTreeSet::new();
    for m in &order {
        let ns = space
            .namespace_index(&m.uri)
            .ok_or_else(|| Error(format!("model {} not registered", m.uri)))?;
        let mut name = module_name(&m.uri);
        while !used.insert(name.clone()) {
            name.push('_');
        }
        modules.insert(ns, name);
    }
    let generator = Gen {
        space: &space,
        modules: modules.clone(),
    };
    let mut files = Vec::new();
    let mut warnings = Vec::new();
    let mut mod_rs = String::new();
    w!(mod_rs, "// This file is generated by opcua-rs-codegen.");
    w!(
        mod_rs,
        "// Do not edit: run `cargo run -p opcua-rs-codegen -- nodeset <file> --out <dir>`."
    );
    w!(mod_rs);
    w!(mod_rs, "//! Types and NodeIds of the companion models:");
    w!(mod_rs, "//!");
    for m in &order {
        let ns = space.namespace_index(&m.uri).unwrap_or_default();
        let name = modules.get(&ns).cloned().unwrap_or_default();
        w!(mod_rs, "//! * [`{name}`]: `{}`", doc(&m.uri));
    }
    w!(mod_rs);
    for m in &order {
        let ns = space.namespace_index(&m.uri).unwrap_or_default();
        let name = modules.get(&ns).cloned().unwrap_or_default();
        let source = m
            .path
            .file_name()
            .map(|f| f.to_string_lossy().into_owned())
            .unwrap_or_default();
        let (code, w) = generator.module(ns, &m.uri, &source)?;
        warnings.extend(w.into_iter().map(|x| format!("{name}: {x}")));
        let code = match rustfmt_config_dir {
            Some(dir) => crate::rustfmt(&code, dir)?,
            None => code,
        };
        files.push((format!("{name}.rs"), code));
        w!(mod_rs, "pub mod {name};");
    }
    let mod_rs = match rustfmt_config_dir {
        Some(dir) => crate::rustfmt(&mod_rs, dir)?,
        None => mod_rs,
    };
    files.push(("mod.rs".to_owned(), mod_rs));
    Ok((files, warnings))
}
