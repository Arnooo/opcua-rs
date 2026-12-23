//! Values: parsing of the command line, text form.

use std::str::FromStr;
use std::time::Duration;

use opcua_rs_client::pseudo_session::ValueType;
use opcua_rs_types::json::{JsonContext, from_json_str};
use opcua_rs_types::{
    ArrayValues, AttributeId, ByteString, DataValue, DateTime, DecodingOptions, Guid, LocalizedText, NodeId,
    QualifiedName, StatusCode, UaString, Variant, VariantTypeId,
};

use crate::error::CliError;

/// Elements of an array printed as text.
const MAX_ELEMENTS: usize = 100;

fn parse<T: FromStr>(text: &str, t: VariantTypeId) -> Result<T, CliError> {
    text.trim()
        .parse()
        .map_err(|_| CliError::usage(format!("{text:?} is not a value of type {t:?}")))
}

fn parse_bytes(text: &str) -> Result<ByteString, CliError> {
    let hex = text.trim();
    let hex = hex.strip_prefix("0x").unwrap_or(hex);
    crate::decode::parse_digits(hex)
        .map(ByteString::from)
        .ok_or_else(|| CliError::usage(format!("{text:?} is not an hexadecimal byte string")))
}

fn parse_status(text: &str) -> Result<StatusCode, CliError> {
    let t = text.trim();
    let number = match t.strip_prefix("0x") {
        Some(h) => u32::from_str_radix(h, 16).ok(),
        None => t.parse().ok(),
    };
    StatusCode::from_name(t)
        .or(number.map(StatusCode::from))
        .ok_or_else(|| CliError::usage(format!("unknown status code {text:?}")))
}

fn parse_node(text: &str) -> Result<NodeId, CliError> {
    NodeId::resolve(text).map_err(|e| CliError::usage(format!("NodeId {text:?}: {e}")))
}

/// The built-in type with this name.
pub fn parse_type(name: &str) -> Result<VariantTypeId, CliError> {
    (1..=25)
        .filter_map(VariantTypeId::from_u8)
        .find(|t| format!("{t:?}").eq_ignore_ascii_case(name))
        .ok_or_else(|| CliError::usage(format!("unknown built-in type {name:?}")))
}

/// The attribute with this name.
pub fn parse_attribute(name: &str) -> Result<AttributeId, CliError> {
    AttributeId::ALL
        .iter()
        .copied()
        .find(|a| a.name().eq_ignore_ascii_case(name))
        .ok_or_else(|| CliError::usage(format!("unknown attribute {name:?}")))
}

fn parse_scalar(text: &str, t: VariantTypeId) -> Result<Variant, CliError> {
    use VariantTypeId as T;
    Ok(match t {
        T::Boolean => parse::<bool>(text, t)?.into(),
        T::SByte => parse::<i8>(text, t)?.into(),
        T::Byte => parse::<u8>(text, t)?.into(),
        T::Int16 => parse::<i16>(text, t)?.into(),
        T::UInt16 => parse::<u16>(text, t)?.into(),
        T::Int32 => parse::<i32>(text, t)?.into(),
        T::UInt32 => parse::<u32>(text, t)?.into(),
        T::Int64 => parse::<i64>(text, t)?.into(),
        T::UInt64 => parse::<u64>(text, t)?.into(),
        T::Float => parse::<f32>(text, t)?.into(),
        T::Double => parse::<f64>(text, t)?.into(),
        T::String => text.into(),
        T::DateTime => parse::<DateTime>(text, t)?.into(),
        T::Guid => parse::<Guid>(text, t)?.into(),
        T::ByteString => parse_bytes(text)?.into(),
        T::NodeId => parse_node(text)?.into(),
        T::StatusCode => parse_status(text)?.into(),
        T::QualifiedName => parse::<QualifiedName>(text, t)?.into(),
        T::LocalizedText => LocalizedText {
            text: text.into(),
            ..Default::default()
        }
        .into(),
        _ => {
            return Err(CliError::usage(format!(
                "values of type {t:?} must be given as json:{{...}} (JSON encoding of OPC UA)"
            )));
        }
    })
}

fn parse_array(items: &[&str], t: VariantTypeId) -> Result<Variant, CliError> {
    fn all<T>(items: &[&str], f: impl Fn(&str) -> Result<T, CliError>) -> Result<Vec<T>, CliError> {
        items.iter().map(|i| f(i.trim())).collect()
    }
    fn each<T: FromStr>(items: &[&str], t: VariantTypeId) -> Result<Vec<T>, CliError> {
        all(items, |i| parse(i, t))
    }
    use ArrayValues as A;
    use VariantTypeId as T;
    Ok(Variant::array(match t {
        T::Boolean => A::Boolean(each(items, t)?),
        T::SByte => A::SByte(each(items, t)?),
        T::Byte => A::Byte(each(items, t)?),
        T::Int16 => A::Int16(each(items, t)?),
        T::UInt16 => A::UInt16(each(items, t)?),
        T::Int32 => A::Int32(each(items, t)?),
        T::UInt32 => A::UInt32(each(items, t)?),
        T::Int64 => A::Int64(each(items, t)?),
        T::UInt64 => A::UInt64(each(items, t)?),
        T::Float => A::Float(each(items, t)?),
        T::Double => A::Double(each(items, t)?),
        T::String => A::String(all(items, |i| Ok(UaString::from(i)))?),
        T::DateTime => A::DateTime(each(items, t)?),
        T::Guid => A::Guid(each(items, t)?),
        T::ByteString => A::ByteString(all(items, parse_bytes)?),
        T::NodeId => A::NodeId(all(items, parse_node)?),
        T::StatusCode => A::StatusCode(all(items, parse_status)?),
        T::QualifiedName => A::QualifiedName(each(items, t)?),
        _ => {
            return Err(CliError::usage(format!(
                "arrays of {t:?} must be given as json:{{...}} (JSON encoding of OPC UA)"
            )));
        }
    }))
}

/// Parses a value for a variable or an argument. `[a,b]` is an array (when the target may hold
/// one), `json:...` a Variant in the JSON encoding of OPC UA, `null` the null value of a target
/// accepting any type.
pub fn parse_value(text: &str, target: ValueType, value_rank: i32) -> Result<Variant, CliError> {
    if let Some(json) = text.strip_prefix("json:") {
        return from_json_str(json, &DecodingOptions::default(), &JsonContext::default())
            .map_err(|e| CliError::usage(format!("invalid JSON value: {e}")));
    }
    let ValueType::BuiltIn(t) = target else {
        if target == ValueType::Any && text == "null" {
            return Ok(Variant::Empty);
        }
        return Err(CliError::usage(format!(
            "the target accepts several types ({target}): give the one of the value with --type, or json:{{...}}"
        )));
    };
    let list = text
        .trim()
        .strip_prefix('[')
        .and_then(|t| t.strip_suffix(']'))
        .filter(|_| value_rank != -1);
    match list {
        Some(l) if l.trim().is_empty() => parse_array(&[], t),
        Some(l) => parse_array(&l.split(',').collect::<Vec<_>>(), t),
        None if value_rank >= 0 && !(t == VariantTypeId::Byte && text.starts_with("0x")) => {
            Err(CliError::usage("an array is expected: [a,b,c]"))
        }
        None if value_rank >= 0 => Ok(parse_bytes(text)?.into()),
        None => parse_scalar(text, t),
    }
}

/// A date (ISO 8601), `now`, or a time before now: `-90s`, `-15m`, `-24h`, `-7d`.
pub fn parse_time(text: &str, now: DateTime) -> Result<DateTime, CliError> {
    let error = || CliError::usage(format!("invalid time {text:?} (2026-01-31T12:00:00Z, now, -15m)"));
    if text == "now" {
        return Ok(now);
    }
    if let Some(ago) = text.strip_prefix('-') {
        let unit = ago.chars().last().ok_or_else(error)?;
        let seconds: u64 = match unit {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86_400,
            _ => return Err(error()),
        };
        let n: u64 = ago.trim_end_matches(unit).parse().map_err(|_| error())?;
        let ms = n
            .checked_mul(seconds * 1000)
            .and_then(|ms| i64::try_from(ms).ok())
            .ok_or_else(error)?;
        return Ok(DateTime::from_unix_millis(
            now.to_unix_millis().saturating_sub(ms),
        ));
    }
    DateTime::parse_iso8601(text).ok_or_else(error)
}

/// Milliseconds as a [`Duration`].
pub(crate) fn millis(ms: u64) -> Duration {
    Duration::from_millis(ms)
}

/// Text of a value. Not sanitized.
pub fn format_variant(v: &Variant) -> String {
    let Variant::Array(a) = v else {
        return v.to_string();
    };
    let n = a.values.len();
    let mut items: Vec<String> = (0..n.min(MAX_ELEMENTS))
        .filter_map(|i| a.values.get(i))
        .map(|v| match v {
            Variant::String(s) => format!("{s:?}"),
            v => format_variant(&v),
        })
        .collect();
    if n > MAX_ELEMENTS {
        items.push(format!("... {n} elements"));
    }
    let list = format!("[{}]", items.join(", "));
    match &a.dimensions {
        Some(d) if d.len() > 1 => format!("{d:?} {list}"),
        _ => list,
    }
}

/// Text of a value with its status when it is not Good. Not sanitized.
pub fn format_data_value(dv: &DataValue) -> String {
    let s = dv.status();
    let value = dv.value.as_ref().map(format_variant);
    match value {
        Some(v) if s == StatusCode::GOOD => v,
        Some(v) if !s.is_bad() => format!("{v}  ({s})"),
        None if s.is_good() => "<null>".into(),
        _ => s.to_string(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn built_in(t: VariantTypeId) -> ValueType {
        ValueType::BuiltIn(t)
    }

    #[test]
    fn scalars_and_arrays() {
        use VariantTypeId as T;
        let p = |s: &str, t, rank| parse_value(s, built_in(t), rank).unwrap();
        assert_eq!(p("-1.5", T::Double, -1), Variant::Double(-1.5));
        assert_eq!(p("true", T::Boolean, -1), Variant::Boolean(true));
        assert_eq!(p("[x]", T::String, -1), Variant::from("[x]"));
        assert_eq!(p("[1, 2,3]", T::Int16, 1), Variant::from(vec![1i16, 2, 3]));
        assert_eq!(p("[]", T::Int16, 1), Variant::from(Vec::<i16>::new()));
        assert_eq!(
            p("0x0a0B", T::ByteString, -1),
            ByteString::from(vec![10u8, 11]).into()
        );
        assert_eq!(p("ns=2;s=a", T::NodeId, -1), NodeId::string(2, "a").into());
        assert_eq!(p("BadTimeout", T::StatusCode, -1), StatusCode::BAD_TIMEOUT.into());
        assert_eq!(
            p("json:{\"UaType\":6,\"Value\":[1,2]}", T::Double, -1),
            Variant::from(vec![1i32, 2])
        );
        assert_eq!(parse_value("null", ValueType::Any, -1).unwrap(), Variant::Empty);
    }

    #[test]
    fn errors() {
        use VariantTypeId as T;
        for (s, t, rank) in [
            ("300", T::Byte, -1),
            ("x", T::Double, -1),
            ("1", T::Int32, 1),
            ("[1,x]", T::Int32, 1),
            ("0xZZ", T::ByteString, -1),
            ("{}", T::ExtensionObject, -1),
            ("json:{", T::Double, -1),
        ] {
            assert!(parse_value(s, built_in(t), rank).is_err(), "{s}");
        }
        assert!(parse_value("1", ValueType::Number, -1).is_err());
        assert!(parse_type("double").is_ok() && parse_type("Dbl").is_err());
        assert!(parse_attribute("browsename").is_ok() && parse_attribute("x").is_err());
    }

    #[test]
    fn times() {
        let now = DateTime::from_unix_millis(1_000_000_000_000);
        let t = |s: &str| parse_time(s, now).map(|t| t.to_unix_millis() - 1_000_000_000_000);
        assert_eq!(t("now").unwrap(), 0);
        assert_eq!(t("-15m").unwrap(), -900_000);
        assert_eq!(t("-2d").unwrap(), -172_800_000);
        for bad in ["-", "-m", "-5x", "yesterday", "-99999999999999999999d", "-é"] {
            assert!(t(bad).is_err(), "{bad}");
        }
        assert!(parse_time("2026-01-31T12:00:00Z", now).is_ok());
    }

    #[test]
    fn text() {
        assert_eq!(format_variant(&vec!["a\n", "b"].into()), r#"["a\n", "b"]"#);
        assert!(format_variant(&vec![0i32; 1000].into()).ends_with("... 1000 elements]"));
        let dv = DataValue::new(1.5).with_status(StatusCode::UNCERTAIN_INITIAL_VALUE);
        assert!(format_data_value(&dv).starts_with("1.5  (UncertainInitialValue"));
        assert_eq!(format_data_value(&DataValue::default()), "<null>");
    }
}
