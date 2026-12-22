//! Generation of the `ServiceRequest` / `ServiceResponse` enums.

use std::collections::BTreeMap;

use crate::Error;
use crate::gen_types::StructIds;
use crate::names::type_ident;

macro_rules! w {
    ($o:expr) => { $o.push('\n') };
    ($o:expr, $($t:tt)*) => {{ $o.push_str(&format!($($t)*)); $o.push('\n'); }};
}

struct Service {
    variant: String,
    ty: String,
    encoding_id: u32,
}

fn services(
    names: &[String],
    suffix: &str,
    ids: &BTreeMap<String, StructIds>,
) -> Result<Vec<Service>, Error> {
    names
        .iter()
        .map(|n| {
            let encoding_id = ids
                .get(n)
                .ok_or_else(|| Error(format!("no DefaultBinary encoding id for {n}")))?
                .binary_encoding;
            let variant = n.strip_suffix(suffix).filter(|v| !v.is_empty()).unwrap_or(n);
            Ok(Service {
                variant: type_ident(variant),
                ty: type_ident(n),
                encoding_id,
            })
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn emit_enum(
    out: &mut String,
    name: &str,
    doc: &str,
    items: &[Service],
    header_ty: &str,
    header_field: &str,
    handle_doc: &str,
) {
    w!(out, "{doc}");
    w!(out, "#[derive(Debug, Clone, PartialEq)]");
    w!(out, "pub enum {name} {{");
    for s in items {
        w!(out, "    /// [`{}`]", s.ty);
        w!(out, "    {}(Box<{}>),", s.variant, s.ty);
    }
    w!(out, "}}");
    w!(out);
    w!(out, "impl {name} {{");
    w!(out, "    /// Name of the message type (`\"ReadRequest\"`).");
    w!(out, "    pub fn type_name(&self) -> &'static str {{");
    w!(out, "        match self {{");
    for s in items {
        w!(out, "            Self::{}(_) => \"{}\",", s.variant, s.ty);
    }
    w!(out, "        }}");
    w!(out, "    }}");
    w!(out);
    w!(
        out,
        "    /// Numeric id (namespace 0) of the `DefaultBinary` encoding of the message."
    );
    w!(out, "    pub fn encoding_id_value(&self) -> u32 {{");
    w!(out, "        match self {{");
    for s in items {
        w!(out, "            Self::{}(_) => {},", s.variant, s.encoding_id);
    }
    w!(out, "        }}");
    w!(out, "    }}");
    w!(out);
    w!(
        out,
        "    /// NodeId of the `DefaultBinary` encoding of the message (the type id prefix)."
    );
    w!(out, "    pub fn encoding_id(&self) -> NodeId {{");
    w!(out, "        NodeId::numeric(0, self.encoding_id_value())");
    w!(out, "    }}");
    w!(out);
    w!(out, "    /// The {header_ty} of the message.");
    w!(out, "    pub fn {header_field}(&self) -> &{header_ty} {{");
    w!(out, "        match self {{");
    for s in items {
        w!(out, "            Self::{}(m) => &m.{header_field},", s.variant);
    }
    w!(out, "        }}");
    w!(out, "    }}");
    w!(out);
    w!(out, "    /// The {header_ty} of the message (mutable).");
    w!(
        out,
        "    pub fn {header_field}_mut(&mut self) -> &mut {header_ty} {{"
    );
    w!(out, "        match self {{");
    for s in items {
        w!(
            out,
            "            Self::{}(m) => &mut m.{header_field},",
            s.variant
        );
    }
    w!(out, "        }}");
    w!(out, "    }}");
    w!(out);
    w!(out, "    /// {handle_doc}");
    w!(out, "    pub fn request_handle(&self) -> u32 {{");
    w!(out, "        self.{header_field}().request_handle");
    w!(out, "    }}");
    w!(out);
    w!(out, "    fn body_byte_len(&self) -> usize {{");
    w!(out, "        match self {{");
    for s in items {
        w!(out, "            Self::{}(m) => m.byte_len(),", s.variant);
    }
    w!(out, "        }}");
    w!(out, "    }}");
    w!(out);
    w!(
        out,
        "    fn encode_body<B: BufMut + ?Sized>(&self, buf: &mut B) -> EncodingResult<()> {{"
    );
    w!(out, "        match self {{");
    for s in items {
        w!(out, "            Self::{}(m) => m.encode(buf),", s.variant);
    }
    w!(out, "        }}");
    w!(out, "    }}");
    w!(out);
    w!(out, "    /// Encoded size including the type id prefix.");
    w!(out, "    pub fn byte_len_with_type_id(&self) -> usize {{");
    w!(
        out,
        "        self.encoding_id().byte_len() + self.body_byte_len()"
    );
    w!(out, "    }}");
    w!(out);
    w!(
        out,
        "    /// Write the binary encoding NodeId of the message, then its body."
    );
    w!(
        out,
        "    pub fn encode_with_type_id<B: BufMut + ?Sized>(&self, buf: &mut B) -> EncodingResult<()> {{"
    );
    w!(out, "        self.encoding_id().encode(buf)?;");
    w!(out, "        self.encode_body(buf)");
    w!(out, "    }}");
    w!(out);
    w!(
        out,
        "    /// Read a binary encoding NodeId and the body of the message it designates."
    );
    w!(out, "    ///");
    w!(
        out,
        "    /// Fails with [`EncodingError::UnsupportedService`] (`BadServiceUnsupported`) when"
    );
    w!(
        out,
        "    /// the type id is not one of the messages of this enum."
    );
    w!(
        out,
        "    pub fn decode_with_type_id(dec: &mut Decoder<'_>) -> EncodingResult<Self> {{"
    );
    w!(out, "        let type_id = NodeId::decode(dec)?;");
    w!(out, "        Ok(match type_id.as_ns0_numeric() {{");
    for s in items {
        w!(
            out,
            "            Some({}) => Self::{}(Box::new({}::decode(dec)?)),",
            s.encoding_id,
            s.variant,
            s.ty
        );
    }
    w!(
        out,
        "            _ => return Err(EncodingError::UnsupportedService(Box::new(type_id))),"
    );
    w!(out, "        }})");
    w!(out, "    }}");
    w!(out, "}}");
    w!(out);
    w!(
        out,
        "/// Encodes with the type id prefix (same as [`{name}::encode_with_type_id`])."
    );
    w!(out, "impl BinaryEncode for {name} {{");
    w!(out, "    fn byte_len(&self) -> usize {{");
    w!(out, "        self.byte_len_with_type_id()");
    w!(out, "    }}");
    w!(
        out,
        "    fn encode<B: BufMut + ?Sized>(&self, buf: &mut B) -> EncodingResult<()> {{"
    );
    w!(out, "        self.encode_with_type_id(buf)");
    w!(out, "    }}");
    w!(out, "}}");
    w!(out);
    w!(
        out,
        "/// Decodes the type id prefix and the body (same as [`{name}::decode_with_type_id`])."
    );
    w!(out, "impl BinaryDecode for {name} {{");
    w!(
        out,
        "    fn decode(dec: &mut Decoder<'_>) -> EncodingResult<Self> {{"
    );
    w!(out, "        Self::decode_with_type_id(dec)");
    w!(out, "    }}");
    w!(out, "}}");
    w!(out);
    for s in items {
        w!(out, "impl From<{}> for {name} {{", s.ty);
        w!(out, "    fn from(m: {}) -> Self {{", s.ty);
        w!(out, "        Self::{}(Box::new(m))", s.variant);
        w!(out, "    }}");
        w!(out, "}}");
        w!(out);
    }
}

pub fn services_file(
    requests: &[String],
    responses: &[String],
    ids: &BTreeMap<String, StructIds>,
    header: &str,
) -> Result<String, Error> {
    let req = services(requests, "Request", ids)?;
    let resp = services(responses, "Response", ids)?;
    let mut out = String::new();
    out.push_str(header);
    w!(out, "use bytes::BufMut;");
    w!(out);
    w!(out, "use crate::NodeId;");
    w!(
        out,
        "use crate::encoding::{{BinaryDecode, BinaryEncode, Decoder, EncodingError, EncodingResult}};"
    );
    w!(out, "use crate::generated::types::*;");
    w!(out);
    emit_enum(
        &mut out,
        "ServiceRequest",
        "/// Any service request, as sent by a client in a MSG/OPN/CLO chunk.",
        &req,
        "RequestHeader",
        "request_header",
        "The request handle of the request header.",
    );
    emit_enum(
        &mut out,
        "ServiceResponse",
        "/// Any service response (or `ServiceFault`), as sent by a server.",
        &resp,
        "ResponseHeader",
        "response_header",
        "The request handle echoed in the response header.",
    );
    w!(out, "impl ServiceResponse {{");
    w!(out, "    /// The service result of the response header.");
    w!(out, "    pub fn service_result(&self) -> crate::StatusCode {{");
    w!(out, "        self.response_header().service_result");
    w!(out, "    }}");
    w!(out);
    w!(out, "    /// `true` for a `ServiceFault`.");
    w!(out, "    pub fn is_service_fault(&self) -> bool {{");
    w!(out, "        matches!(self, Self::ServiceFault(_))");
    w!(out, "    }}");
    w!(out, "}}");
    Ok(out)
}
