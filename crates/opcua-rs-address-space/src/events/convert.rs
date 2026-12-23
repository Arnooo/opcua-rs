//! Type conversions and comparisons of content filters (Part 4 §7.7.3, conversion and data
//! type precedence tables) and the `Like` pattern matcher.

use std::cell::Cell;
use std::cmp::Ordering;

use opcua_rs_types::{
    ByteString, DateTime, ExpandedNodeId, Guid, LocalizedText, NodeId, QualifiedName, StatusCode, UaString,
    Variant, VariantTypeId,
};

/// Work budget of one filter evaluation: whatever a filter does, its cost stays bounded.
/// Once exhausted, the operators resolve to NULL.
#[derive(Debug)]
pub(crate) struct Budget(Cell<usize>);

impl Budget {
    pub fn new(units: usize) -> Self {
        Self(Cell::new(units))
    }

    /// Takes `units` (at least 1); `false` when the budget is exhausted.
    pub fn charge(&self, units: usize) -> bool {
        match self.0.get().checked_sub(units.max(1)) {
            Some(left) => {
                self.0.set(left);
                true
            }
            None => {
                self.0.set(0);
                false
            }
        }
    }
}

/// Approximate cost of copying or comparing a value.
pub(crate) fn cost(v: &Variant) -> usize {
    match v {
        Variant::String(s) => 1 + s.len() / 16,
        Variant::ByteString(b) => 1 + b.len() / 16,
        Variant::LocalizedText(t) => 1 + t.text.len() / 16,
        Variant::QualifiedName(q) => 1 + q.name.len() / 16,
        Variant::XmlElement(x) => 1 + x.as_str().len() / 16,
        Variant::Array(a) => 1 + a.values.len(),
        Variant::ExtensionObject(_) | Variant::DataValue(_) | Variant::DiagnosticInfo(_) => 64,
        _ => 1,
    }
}

/// `true` for a null value: no value, or a null string / byte string / node id / text.
pub(crate) fn is_null(v: &Variant) -> bool {
    match v {
        Variant::Empty => true,
        Variant::String(s) => s.is_null(),
        Variant::ByteString(b) => b.is_null(),
        Variant::XmlElement(x) => x.0.is_null(),
        Variant::NodeId(n) => n.is_null(),
        Variant::ExpandedNodeId(n) => n.node_id.is_null(),
        Variant::LocalizedText(t) => t.text.is_null() && t.locale.is_null(),
        Variant::QualifiedName(q) => q.namespace_index == 0 && q.name.is_null(),
        Variant::ExtensionObject(e) => e.is_null(),
        _ => false,
    }
}

/// Data type precedence (Part 4 §7.7.3): the operand with the higher rank number is converted
/// to the type of the other one. `None`: no conversion between different types.
fn rank(t: VariantTypeId) -> Option<u8> {
    use VariantTypeId as T;
    Some(match t {
        T::Double => 1,
        T::Float => 2,
        T::Int64 => 3,
        T::UInt64 => 4,
        T::Int32 => 5,
        T::UInt32 => 6,
        T::StatusCode => 7,
        T::Int16 => 8,
        T::UInt16 => 9,
        T::SByte => 10,
        T::Byte => 11,
        T::Boolean => 12,
        T::Guid => 13,
        T::String => 14,
        T::ExpandedNodeId => 15,
        T::NodeId => 16,
        T::LocalizedText => 17,
        T::QualifiedName => 18,
        _ => return None,
    })
}

fn is_integer(t: VariantTypeId) -> bool {
    use VariantTypeId as T;
    matches!(
        t,
        T::SByte | T::Byte | T::Int16 | T::UInt16 | T::Int32 | T::UInt32 | T::Int64 | T::UInt64
    )
}

fn is_number(t: VariantTypeId) -> bool {
    is_integer(t) || matches!(t, VariantTypeId::Float | VariantTypeId::Double)
}

/// `true` when the conversion table allows an implicit conversion.
fn implicit_allowed(from: VariantTypeId, to: VariantTypeId) -> bool {
    use VariantTypeId as T;
    match from {
        _ if from == to => true,
        T::Boolean => is_number(to),
        T::StatusCode => matches!(to, T::Int32 | T::UInt32 | T::Int64 | T::UInt64),
        T::UInt16 if to == T::StatusCode => true,
        T::String => is_number(to) || matches!(to, T::Boolean | T::Guid),
        T::ExpandedNodeId | T::LocalizedText => to == T::String,
        T::NodeId => matches!(to, T::ExpandedNodeId | T::String),
        T::QualifiedName => matches!(to, T::String | T::LocalizedText),
        _ if is_number(from) && is_number(to) => match (rank(from), rank(to)) {
            (Some(f), Some(t)) => t < f,
            _ => false,
        },
        _ => false,
    }
}

#[derive(Clone, Copy)]
enum Num {
    Int(i128),
    Float(f64),
}

fn as_num(v: &Variant) -> Option<Num> {
    Some(match v {
        Variant::Boolean(b) => Num::Int(i128::from(*b)),
        Variant::SByte(x) => Num::Int(i128::from(*x)),
        Variant::Byte(x) => Num::Int(i128::from(*x)),
        Variant::Int16(x) => Num::Int(i128::from(*x)),
        Variant::UInt16(x) => Num::Int(i128::from(*x)),
        Variant::Int32(x) => Num::Int(i128::from(*x)),
        Variant::UInt32(x) => Num::Int(i128::from(*x)),
        Variant::Int64(x) => Num::Int(i128::from(*x)),
        Variant::UInt64(x) => Num::Int(i128::from(*x)),
        Variant::Float(x) => Num::Float(f64::from(*x)),
        Variant::Double(x) => Num::Float(*x),
        Variant::StatusCode(s) => Num::Int(i128::from(s.bits())),
        _ => return None,
    })
}

/// Numeric value of a scalar (integers beyond 2^53 are rounded).
#[allow(clippy::cast_precision_loss)]
pub(crate) fn to_f64(v: &Variant) -> Option<f64> {
    Some(match as_num(v)? {
        Num::Int(i) => i as f64,
        Num::Float(f) => f,
    })
}

#[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
fn from_num(n: Num, to: VariantTypeId) -> Option<Variant> {
    use VariantTypeId as T;
    let i = match (n, to) {
        (Num::Int(i), T::Double) => return Some(Variant::Double(i as f64)),
        (Num::Float(f), T::Double) => return Some(Variant::Double(f)),
        (Num::Int(i), T::Float) => return Some(Variant::Float(i as f32)),
        (Num::Float(f), T::Float) => {
            let r = f as f32;
            return (r.is_finite() || !f.is_finite()).then_some(Variant::Float(r));
        }
        (Num::Int(i), _) => i,
        // rounded to the nearest integer; the range checks below reject what does not fit
        (Num::Float(f), _) if f.is_finite() && f.abs() < 1e30 => f.round() as i128,
        (Num::Float(_), _) => return None,
    };
    Some(match to {
        T::Boolean => Variant::Boolean(i != 0),
        T::SByte => Variant::SByte(i.try_into().ok()?),
        T::Byte => Variant::Byte(i.try_into().ok()?),
        T::Int16 => Variant::Int16(i.try_into().ok()?),
        T::UInt16 => Variant::UInt16(i.try_into().ok()?),
        T::Int32 => Variant::Int32(i.try_into().ok()?),
        T::UInt32 => Variant::UInt32(i.try_into().ok()?),
        T::Int64 => Variant::Int64(i.try_into().ok()?),
        T::UInt64 => Variant::UInt64(i.try_into().ok()?),
        T::StatusCode => Variant::StatusCode(StatusCode::from_u32(i.try_into().ok()?)),
        _ => return None,
    })
}

/// Text form of a value, `None` when the type does not convert to String.
fn to_text(v: &Variant) -> Option<String> {
    Some(match v {
        Variant::String(s) => s.as_str().to_owned(),
        Variant::LocalizedText(t) => t.text.as_str().to_owned(),
        Variant::QualifiedName(q) => q.to_string(),
        Variant::NodeId(n) => n.to_string(),
        Variant::ExpandedNodeId(n) => n.to_string(),
        Variant::Guid(g) => g.to_string(),
        Variant::DateTime(d) => d.to_string(),
        Variant::Boolean(b) => b.to_string(),
        Variant::Float(f) => f.to_string(),
        Variant::Double(f) => f.to_string(),
        Variant::XmlElement(x) => x.as_str().to_owned(),
        other => match as_num(other)? {
            Num::Int(i) => i.to_string(),
            Num::Float(f) => f.to_string(),
        },
    })
}

fn parse_text(s: &str, to: VariantTypeId) -> Option<Variant> {
    use VariantTypeId as T;
    let t = s.trim();
    Some(match to {
        T::Boolean if t == "1" || t.eq_ignore_ascii_case("true") => Variant::Boolean(true),
        T::Boolean if t == "0" || t.eq_ignore_ascii_case("false") => Variant::Boolean(false),
        T::Guid => Variant::Guid(t.parse::<Guid>().ok()?),
        T::DateTime => Variant::DateTime(t.parse::<DateTime>().ok()?),
        T::NodeId => Variant::from(s.parse::<NodeId>().ok()?),
        T::ExpandedNodeId => Variant::from(s.parse::<ExpandedNodeId>().ok()?),
        T::LocalizedText => Variant::from(LocalizedText::text(s)),
        T::QualifiedName => Variant::from(s.parse::<QualifiedName>().ok()?),
        _ if is_number(to) => {
            let n = match t.parse::<i128>() {
                Ok(i) => Num::Int(i),
                Err(_) => Num::Float(t.parse::<f64>().ok()?),
            };
            from_num(n, to)?
        }
        _ => return None,
    })
}

/// Implicit (operators) or explicit (`Cast`) conversion of a scalar; `None` when the
/// conversion does not exist or fails.
pub(crate) fn convert(v: &Variant, to: VariantTypeId, explicit: bool) -> Option<Variant> {
    use VariantTypeId as T;
    if v.is_array() {
        return None;
    }
    let from = v.type_id();
    if from == to {
        return Some(v.clone());
    }
    if !explicit && !implicit_allowed(from, to) {
        return None;
    }
    if to == T::String {
        return to_text(v).map(Variant::from);
    }
    Some(match v {
        Variant::String(s) => parse_text(s.as_str(), to)?,
        Variant::NodeId(n) if to == T::ExpandedNodeId => Variant::from(ExpandedNodeId::new((**n).clone())),
        Variant::ExpandedNodeId(n)
            if to == T::NodeId && n.namespace_uri.is_empty() && n.server_index == 0 =>
        {
            Variant::from(n.node_id.clone())
        }
        Variant::QualifiedName(q) if to == T::LocalizedText => {
            Variant::from(LocalizedText::text(q.name.clone()))
        }
        Variant::Guid(g) if to == T::ByteString => Variant::ByteString(ByteString::from(g.to_binary())),
        Variant::ByteString(b) if to == T::Guid => {
            let bytes: [u8; 16] = b.as_bytes().try_into().ok()?;
            Variant::Guid(Guid::from_binary(bytes))
        }
        _ => from_num(as_num(v)?, to)?,
    })
}

/// Both operands in their common type, `None` when there is no implicit conversion.
fn common(a: &Variant, b: &Variant) -> Option<(Variant, Variant)> {
    let (ta, tb) = (a.type_id(), b.type_id());
    if rank(ta)? > rank(tb)? {
        Some((convert(a, tb, false)?, b.clone()))
    } else {
        Some((a.clone(), convert(b, ta, false)?))
    }
}

/// `Equals`: `None` = NULL operand (or budget exhausted).
pub(crate) fn equals(a: &Variant, b: &Variant, budget: &Budget) -> Option<bool> {
    if is_null(a) || is_null(b) || !budget.charge(cost(a).max(cost(b))) {
        return None;
    }
    if a.is_array() || b.is_array() {
        return Some(a == b);
    }
    Some(if a.type_id() == b.type_id() {
        equal_same_type(a, b)
    } else {
        common(a, b).is_some_and(|(x, y)| equal_same_type(&x, &y))
    })
}

fn equal_same_type(a: &Variant, b: &Variant) -> bool {
    match (a, b) {
        // the locale is not significant
        (Variant::LocalizedText(x), Variant::LocalizedText(y)) => x.text == y.text,
        _ => a == b,
    }
}

/// Result of an ordered comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Compared {
    /// An operand is NULL.
    Null,
    /// No common type, or the type has no order: the operator is FALSE.
    Unordered,
    /// Order of the operands.
    Ordered(Ordering),
}

/// Order of two operands (`GreaterThan`, `Between`...).
pub(crate) fn compare(a: &Variant, b: &Variant, budget: &Budget) -> Compared {
    if is_null(a) || is_null(b) || !budget.charge(cost(a).max(cost(b))) {
        return Compared::Null;
    }
    if a.is_array() || b.is_array() {
        return Compared::Unordered;
    }
    let ordered = if a.type_id() == b.type_id() {
        order_same_type(a, b)
    } else {
        common(a, b).and_then(|(x, y)| order_same_type(&x, &y))
    };
    ordered.map_or(Compared::Unordered, Compared::Ordered)
}

fn order_same_type(a: &Variant, b: &Variant) -> Option<Ordering> {
    match (a, b) {
        (Variant::Float(x), Variant::Float(y)) => x.partial_cmp(y),
        (Variant::Double(x), Variant::Double(y)) => x.partial_cmp(y),
        (Variant::String(x), Variant::String(y)) => Some(x.as_str().cmp(y.as_str())),
        (Variant::LocalizedText(x), Variant::LocalizedText(y)) => Some(x.text.as_str().cmp(y.text.as_str())),
        (Variant::DateTime(x), Variant::DateTime(y)) => Some(x.ticks().cmp(&y.ticks())),
        (Variant::Guid(x), Variant::Guid(y)) => Some(x.to_bytes().cmp(&y.to_bytes())),
        (Variant::ByteString(x), Variant::ByteString(y)) => Some(x.as_bytes().cmp(y.as_bytes())),
        _ => match (as_num(a)?, as_num(b)?) {
            (Num::Int(x), Num::Int(y)) => Some(x.cmp(&y)),
            _ => None,
        },
    }
}

/// Boolean value of an operand of `And` / `Or` / `Not` (`None` = NULL).
pub(crate) fn as_boolean(v: &Variant) -> Option<bool> {
    match v {
        Variant::Boolean(b) => Some(*b),
        Variant::String(s) => match parse_text(s.as_str(), VariantTypeId::Boolean) {
            Some(Variant::Boolean(b)) => Some(b),
            _ => None,
        },
        _ => None,
    }
}

/// `BitwiseAnd` / `BitwiseOr` of two integers; NULL for anything else.
pub(crate) fn bitwise(a: &Variant, b: &Variant, and: bool) -> Variant {
    if !is_integer(a.type_id()) || !is_integer(b.type_id()) || a.is_array() || b.is_array() {
        return Variant::Empty;
    }
    let pair = if a.type_id() == b.type_id() {
        Some((a.clone(), b.clone()))
    } else {
        common(a, b)
    };
    let Some((x, y)) = pair else {
        return Variant::Empty;
    };
    match (as_num(&x), as_num(&y)) {
        (Some(Num::Int(i)), Some(Num::Int(j))) => {
            let r = if and { i & j } else { i | j };
            from_num(Num::Int(r), x.type_id()).unwrap_or_default()
        }
        _ => Variant::Empty,
    }
}

/// Text of an operand of `Like` (`None` = NULL or not convertible to String).
pub(crate) fn like_text(v: &Variant) -> Option<UaString> {
    if is_null(v) {
        return None;
    }
    match convert(v, VariantTypeId::String, false)? {
        Variant::String(s) => Some(s),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    /// `%`
    Any,
    /// `_`
    One,
    Char(char),
    /// `[abc]`, `[a-f]`, `[^0-9]`
    Set {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

impl Token {
    fn matches(&self, c: char) -> bool {
        match self {
            Self::Any | Self::One => true,
            Self::Char(x) => *x == c,
            Self::Set { negated, ranges } => ranges.iter().any(|(a, b)| (*a..=*b).contains(&c)) != *negated,
        }
    }
}

/// A parsed `Like` pattern (`%`, `_`, `\` escape, `[]` lists and ranges, `[^]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LikePattern(Vec<Token>);

/// Longest `Like` pattern (characters).
pub(crate) const MAX_LIKE_PATTERN: usize = 4096;

impl LikePattern {
    /// `None` when the pattern is malformed (unterminated list, trailing escape) or too long.
    pub fn parse(pattern: &str) -> Option<Self> {
        if pattern.len() > MAX_LIKE_PATTERN * 4 || pattern.chars().count() > MAX_LIKE_PATTERN {
            return None;
        }
        let mut tokens = Vec::new();
        let mut chars = pattern.chars();
        while let Some(c) = chars.next() {
            let token = match c {
                '%' if tokens.last() == Some(&Token::Any) => continue,
                '%' => Token::Any,
                '_' => Token::One,
                '\\' => Token::Char(chars.next()?),
                '[' => {
                    let mut set: Vec<(char, bool)> = Vec::new();
                    let mut negated = false;
                    loop {
                        match chars.next()? {
                            ']' => break,
                            '^' if set.is_empty() && !negated => negated = true,
                            '\\' => set.push((chars.next()?, true)),
                            c => set.push((c, false)),
                        }
                    }
                    Token::Set {
                        negated,
                        ranges: ranges(&set),
                    }
                }
                c => Token::Char(c),
            };
            tokens.push(token);
        }
        Some(Self(tokens))
    }

    /// Whole-text match; `None` when the budget is exhausted. Backtracks to the last `%`
    /// only, so the cost is at most `pattern × text`.
    pub fn matches(&self, text: &str, budget: &Budget) -> Option<bool> {
        let mut rest = text.chars();
        let mut p = 0usize;
        // position after the last `%`, and the text following what this `%` covers
        let mut back: Option<(usize, std::str::Chars<'_>)> = None;
        loop {
            let token = self.0.get(p);
            let units = match token {
                Some(Token::Set { ranges, .. }) => ranges.len(),
                _ => 1,
            };
            if !budget.charge(units) {
                return None;
            }
            if token == Some(&Token::Any) {
                p += 1;
                back = Some((p, rest.clone()));
                continue;
            }
            let mut ahead = rest.clone();
            match (ahead.next(), token) {
                (None, None) => return Some(true),
                (None, Some(_)) => return Some(false),
                (Some(c), Some(token)) if token.matches(c) => {
                    rest = ahead;
                    p += 1;
                }
                _ => {
                    let Some((after, covered)) = &mut back else {
                        return Some(false);
                    };
                    if covered.next().is_none() {
                        return Some(false);
                    }
                    p = *after;
                    rest = covered.clone();
                }
            }
        }
    }
}

/// `a-f` ranges of a list; an escaped, leading or trailing `-` is literal.
fn ranges(set: &[(char, bool)]) -> Vec<(char, char)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while let Some((c, _)) = set.get(i) {
        match (set.get(i + 1), set.get(i + 2)) {
            (Some(('-', false)), Some((end, _))) => {
                out.push((*c, *end));
                i += 3;
            }
            _ => {
                out.push((*c, *c));
                i += 1;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn like(text: &str, pattern: &str) -> bool {
        LikePattern::parse(pattern)
            .unwrap()
            .matches(text, &Budget::new(1_000_000))
            .unwrap()
    }

    #[test]
    fn like_patterns() {
        for (text, pattern, expected) in [
            ("main", "main%", true),
            ("mainly", "main%", true),
            ("a main", "main%", false),
            ("open", "%en%", true),
            ("entry", "%en%", true),
            ("xyz", "%en%", false),
            ("50%", "50\\%", true),
            ("505", "50\\%", false),
            ("aXb", "a_b", true),
            ("ab", "a_b", false),
            ("abc1", "abc[13-68]", true),
            ("abc5", "abc[13-68]", true),
            ("abc7", "abc[13-68]", false),
            ("abc8", "abc[13-68]", true),
            ("abc", "abc[13-68]", false),
            ("xyzd", "xyz[c-f]", true),
            ("xyzg", "xyz[c-f]", false),
            ("ABC4", "ABC[^13-5]", false),
            ("ABC2", "ABC[^13-5]", true),
            ("M[1]", "M\\[1\\]", true),
            ("", "", true),
            ("", "%", true),
            ("", "_", false),
            ("aabaac", "%a_c", true),
            ("aabaacx", "%a_c", false),
            ("abcabd", "ab%abd", true),
            ("été", "_t_", true),
        ] {
            assert_eq!(like(text, pattern), expected, "{text} like {pattern}");
        }
        assert!(LikePattern::parse("abc[12").is_none());
        assert!(LikePattern::parse("abc\\").is_none());
        assert!(LikePattern::parse(&"a".repeat(MAX_LIKE_PATTERN + 1)).is_none());
    }

    #[test]
    fn like_budget() {
        let p = LikePattern::parse(&"%a".repeat(500)).unwrap();
        let text = "b".repeat(20_000);
        assert_eq!(p.matches(&text, &Budget::new(1000)), None);
        assert_eq!(p.matches(&text, &Budget::new(1_000_000)), Some(false));
    }

    #[test]
    fn conversions() {
        use VariantTypeId as T;
        let i = |v: Variant, t| convert(&v, t, false);
        let e = |v: Variant, t| convert(&v, t, true);
        assert_eq!(i(Variant::Byte(3), T::Double), Some(Variant::Double(3.0)));
        assert_eq!(i(Variant::Double(3.0), T::Byte), None);
        assert_eq!(e(Variant::Double(3.6), T::Byte), Some(Variant::Byte(4)));
        assert_eq!(e(Variant::Double(300.0), T::Byte), None);
        assert_eq!(e(Variant::Double(f64::NAN), T::Int32), None);
        assert_eq!(i(Variant::from("12"), T::Int32), Some(Variant::Int32(12)));
        assert_eq!(i(Variant::from("abc"), T::Int32), None);
        assert_eq!(i(Variant::from("2024-01-01T00:00:00Z"), T::DateTime), None);
        assert!(e(Variant::from("2024-01-01T00:00:00Z"), T::DateTime).is_some());
        assert_eq!(i(Variant::Int32(-1), T::UInt64), None);
        assert_eq!(e(Variant::Int32(7), T::String), Some(Variant::from("7")));
    }

    #[test]
    fn comparisons() {
        let b = Budget::new(1000);
        let v = |x: i32| Variant::Int32(x);
        assert_eq!(equals(&v(1), &Variant::Double(1.0), &b), Some(true));
        assert_eq!(equals(&v(1), &Variant::from("1"), &b), Some(true));
        assert_eq!(
            equals(&v(1), &Variant::DateTime(DateTime::now()), &b),
            Some(false)
        );
        assert_eq!(equals(&v(1), &Variant::Empty, &b), None);
        let greater = Compared::Ordered(Ordering::Greater);
        assert_eq!(compare(&Variant::UInt16(500), &v(400), &b), greater);
        let text = Variant::from(LocalizedText::text("b"));
        assert_eq!(compare(&text, &Variant::from("a"), &b), greater);
        assert_eq!(
            compare(&Variant::Double(f64::NAN), &v(1), &b),
            Compared::Unordered
        );
        assert_eq!(bitwise(&v(6), &Variant::UInt32(3), true), v(2));
        assert_eq!(bitwise(&v(6), &Variant::Double(3.0), true), Variant::Empty);
    }
}
