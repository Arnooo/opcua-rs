//! Identifier conversions.

const KEYWORDS: &[&str] = &[
    "as", "async", "await", "break", "const", "continue", "dyn", "else", "enum", "extern", "false", "fn",
    "for", "gen", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub", "ref", "return",
    "static", "struct", "trait", "true", "type", "unsafe", "use", "where", "while", "abstract", "become",
    "box", "do", "final", "macro", "override", "priv", "typeof", "unsized", "virtual", "yield", "try",
];

/// `NamespaceURI` → `namespace_uri`, `EURange` → `eu_range`, `PriorityValue_DSCP` →
/// `priority_value_dscp`.
pub fn snake_case(name: &str) -> String {
    let chars: Vec<char> = name.chars().collect();
    let mut out = String::with_capacity(name.len() + 4);
    for (i, &c) in chars.iter().enumerate() {
        if c == '_' {
            if !out.ends_with('_') && !out.is_empty() {
                out.push('_');
            }
            continue;
        }
        if c.is_uppercase() {
            let prev = if i > 0 { chars.get(i - 1).copied() } else { None };
            let next = chars.get(i + 1).copied();
            let boundary = match prev {
                None | Some('_') => false,
                Some(p) if p.is_lowercase() || p.is_ascii_digit() => true,
                Some(p) if p.is_uppercase() => next.is_some_and(char::is_lowercase),
                _ => false,
            };
            if boundary && !out.ends_with('_') {
                out.push('_');
            }
            out.extend(c.to_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// `BadNodeIdUnknown` → `BAD_NODE_ID_UNKNOWN`.
pub fn upper_snake_case(name: &str) -> String {
    snake_case(name).to_uppercase()
}

/// Make a field / function identifier valid.
pub fn field_ident(name: &str) -> String {
    let s = snake_case(name);
    if matches!(s.as_str(), "self" | "super" | "crate" | "Self") {
        format!("{s}_")
    } else if KEYWORDS.contains(&s.as_str()) {
        format!("r#{s}")
    } else if s.starts_with(|c: char| c.is_ascii_digit()) {
        format!("_{s}")
    } else {
        s
    }
}

/// Make a type / variant identifier valid (names from the schemas are already CamelCase).
pub fn type_ident(name: &str) -> String {
    let s: String = name
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    if s.starts_with(|c: char| c.is_ascii_digit()) {
        format!("V{s}")
    } else if s == "Self" {
        "Self_".to_owned()
    } else {
        s
    }
}

/// Make a constant identifier valid.
pub fn const_ident(name: &str) -> String {
    let s = upper_snake_case(name);
    if s.starts_with(|c: char| c.is_ascii_digit()) {
        format!("V{s}")
    } else {
        s
    }
}

/// Escape a doc comment line.
pub fn doc(text: &str) -> String {
    text.replace('\r', "")
        .lines()
        .map(str::trim)
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snake() {
        assert_eq!(snake_case("NamespaceURI"), "namespace_uri");
        assert_eq!(snake_case("EURange"), "eu_range");
        assert_eq!(snake_case("ZeroRTT"), "zero_rtt");
        assert_eq!(snake_case("PriorityValue_DSCP"), "priority_value_dscp");
        assert_eq!(snake_case("RequestHeader"), "request_header");
        assert_eq!(snake_case("UInt32"), "u_int32");
        assert_eq!(upper_snake_case("BadNodeIdUnknown"), "BAD_NODE_ID_UNKNOWN");
        assert_eq!(field_ident("Type"), "r#type");
    }
}
