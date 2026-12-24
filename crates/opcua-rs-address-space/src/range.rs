//! NumericRange (Part 4 §7.27) parsing and application to values (node-opcua
//! `node-opcua-numeric-range`).

use opcua_rs_types::{ArrayValues, ByteString, StatusCode, UaString, Variant, VariantArray};

/// Maximum number of dimensions accepted in a range.
const MAX_DIMENSIONS: usize = 8;

/// A parsed index range: one inclusive `(low, high)` pair per dimension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexRange {
    /// Inclusive bounds per dimension.
    pub dimensions: Vec<(u32, u32)>,
}

impl IndexRange {
    /// Parse `"1"`, `"1:3"`, `"0:1,2:4"`. `Ok(None)` for a null or empty string.
    /// Syntax errors (including `low >= high`) give `BadIndexRangeInvalid`.
    pub fn parse(s: &str) -> Result<Option<IndexRange>, StatusCode> {
        if s.is_empty() {
            return Ok(None);
        }
        let mut dimensions = Vec::new();
        for part in s.split(',') {
            if dimensions.len() >= MAX_DIMENSIONS {
                return Err(StatusCode::BAD_INDEX_RANGE_INVALID);
            }
            let parse = |x: &str| -> Result<u32, StatusCode> {
                if x.is_empty() || !x.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(StatusCode::BAD_INDEX_RANGE_INVALID);
                }
                x.parse::<u32>().map_err(|_| StatusCode::BAD_INDEX_RANGE_INVALID)
            };
            let pair = match part.split_once(':') {
                Some((a, b)) => {
                    let (a, b) = (parse(a)?, parse(b)?);
                    if a >= b {
                        return Err(StatusCode::BAD_INDEX_RANGE_INVALID);
                    }
                    (a, b)
                }
                None => {
                    let a = parse(part)?;
                    (a, a)
                }
            };
            dimensions.push(pair);
        }
        Ok(Some(IndexRange { dimensions }))
    }

    /// Parse an optional `NumericRange` string as received in ReadValueId / WriteValue.
    pub fn from_option(range: Option<&UaString>) -> Result<Option<IndexRange>, StatusCode> {
        match range.and_then(|r| r.value()) {
            Some(s) => Self::parse(s),
            None => Ok(None),
        }
    }

    /// Select the part of `value` covered by the range. `BadIndexRangeNoData` when the range
    /// is outside the value, `BadIndexRangeInvalid` when the number of dimensions does not
    /// fit the value.
    pub fn read(&self, value: &Variant) -> Result<Variant, StatusCode> {
        let dims = self.dimensions.as_slice();
        match value {
            Variant::String(s) => match dims {
                [d] => substring(s, *d).map(Variant::String),
                _ => Err(StatusCode::BAD_INDEX_RANGE_INVALID),
            },
            Variant::ByteString(b) => match dims {
                [d] => subbytes(b, *d).map(Variant::ByteString),
                _ => Err(StatusCode::BAD_INDEX_RANGE_INVALID),
            },
            Variant::Array(a) => read_array(a, dims),
            Variant::Empty => Err(StatusCode::BAD_INDEX_RANGE_NO_DATA),
            _ => Err(StatusCode::BAD_INDEX_RANGE_INVALID),
        }
    }

    /// Replace the part of `target` covered by the range with `value` (which must have
    /// exactly the size of the range and the same element type).
    pub fn write(&self, target: &Variant, value: &Variant) -> Result<Variant, StatusCode> {
        let dims = self.dimensions.as_slice();
        match (target, value) {
            (Variant::String(t), Variant::String(v)) => {
                let [(lo, hi)] = dims else {
                    return Err(StatusCode::BAD_INDEX_RANGE_INVALID);
                };
                let mut chars: Vec<char> = t.as_str().chars().collect();
                let range = clamp_exact(*lo, *hi, chars.len())?;
                let new: Vec<char> = v.as_str().chars().collect();
                let slot = chars.get_mut(range).ok_or(StatusCode::BAD_INDEX_RANGE_NO_DATA)?;
                if slot.len() != new.len() {
                    return Err(StatusCode::BAD_INDEX_RANGE_INVALID);
                }
                slot.copy_from_slice(&new);
                Ok(Variant::String(chars.into_iter().collect::<String>().into()))
            }
            (Variant::ByteString(t), Variant::ByteString(v)) => {
                let [(lo, hi)] = dims else {
                    return Err(StatusCode::BAD_INDEX_RANGE_INVALID);
                };
                let mut bytes = t.as_bytes().to_vec();
                let range = clamp_exact(*lo, *hi, bytes.len())?;
                let slot = bytes.get_mut(range).ok_or(StatusCode::BAD_INDEX_RANGE_NO_DATA)?;
                if slot.len() != v.as_bytes().len() {
                    return Err(StatusCode::BAD_INDEX_RANGE_INVALID);
                }
                slot.copy_from_slice(v.as_bytes());
                Ok(Variant::ByteString(ByteString::from(bytes)))
            }
            (Variant::Array(t), Variant::Array(v)) => {
                let shape = shape_of(t);
                if dims.len() != shape.len() {
                    return Err(StatusCode::BAD_INDEX_RANGE_INVALID);
                }
                if shape
                    .iter()
                    .zip(dims)
                    .any(|(len, (_, hi))| usize::try_from(*hi).map_or(true, |h| h >= *len))
                {
                    return Err(StatusCode::BAD_INDEX_RANGE_NO_DATA);
                }
                let indices = flat_indices(&shape, dims)?;
                // the same shape, not only the same number of elements
                let selected = dims.iter().map(|(lo, hi)| u64::from(*hi) - u64::from(*lo) + 1);
                let given = shape_of(v);
                if indices.len() != v.values.len()
                    || given.len() != dims.len()
                    || !selected.eq(given.iter().map(|n| u64::try_from(*n).unwrap_or(u64::MAX)))
                {
                    return Err(StatusCode::BAD_INDEX_RANGE_INVALID);
                }
                let mut out = (**t).clone();
                put(&mut out.values, &v.values, &indices)?;
                Ok(Variant::Array(Box::new(out)))
            }
            (Variant::Empty, _) => Err(StatusCode::BAD_INDEX_RANGE_NO_DATA),
            _ => Err(StatusCode::BAD_TYPE_MISMATCH),
        }
    }
}

/// Inclusive `lo..=hi` clamped to `len`; `BadIndexRangeNoData` when `lo` is out of bounds.
fn clamp(lo: u32, hi: u32, len: usize) -> Result<std::ops::RangeInclusive<usize>, StatusCode> {
    let lo = usize::try_from(lo).map_err(|_| StatusCode::BAD_INDEX_RANGE_NO_DATA)?;
    let hi = usize::try_from(hi).unwrap_or(usize::MAX);
    if lo >= len {
        return Err(StatusCode::BAD_INDEX_RANGE_NO_DATA);
    }
    Ok(lo..=hi.min(len.saturating_sub(1)))
}

/// Inclusive range that must lie entirely inside `len` (writes).
fn clamp_exact(lo: u32, hi: u32, len: usize) -> Result<std::ops::RangeInclusive<usize>, StatusCode> {
    let r = clamp(lo, hi, len)?;
    if usize::try_from(hi).map_or(true, |h| h >= len) {
        return Err(StatusCode::BAD_INDEX_RANGE_NO_DATA);
    }
    Ok(r)
}

fn substring(s: &UaString, (lo, hi): (u32, u32)) -> Result<UaString, StatusCode> {
    let chars: Vec<char> = s.as_str().chars().collect();
    let r = clamp(lo, hi, chars.len())?;
    let part = chars.get(r).ok_or(StatusCode::BAD_INDEX_RANGE_NO_DATA)?;
    Ok(part.iter().collect::<String>().into())
}

fn subbytes(b: &ByteString, (lo, hi): (u32, u32)) -> Result<ByteString, StatusCode> {
    let r = clamp(lo, hi, b.as_bytes().len())?;
    let part = b.as_bytes().get(r).ok_or(StatusCode::BAD_INDEX_RANGE_NO_DATA)?;
    Ok(ByteString::from(part))
}

fn shape_of(a: &VariantArray) -> Vec<usize> {
    match &a.dimensions {
        Some(d) => d.iter().map(|&x| usize::try_from(x).unwrap_or(0)).collect(),
        None => vec![a.values.len()],
    }
}

/// Row-major flat indices selected by `dims` in an array of `shape`.
fn flat_indices(shape: &[usize], dims: &[(u32, u32)]) -> Result<Vec<usize>, StatusCode> {
    let mut ranges = Vec::with_capacity(dims.len());
    for (len, (lo, hi)) in shape.iter().zip(dims) {
        ranges.push(clamp(*lo, *hi, *len)?);
    }
    let mut out = vec![0usize];
    for (i, r) in ranges.iter().enumerate() {
        let stride: usize = shape.iter().skip(i + 1).product();
        let mut next = Vec::with_capacity(out.len() * (r.end() - r.start() + 1));
        for base in &out {
            for k in r.clone() {
                next.push(base + k * stride);
            }
        }
        out = next;
    }
    Ok(out)
}

fn read_array(a: &VariantArray, dims: &[(u32, u32)]) -> Result<Variant, StatusCode> {
    let shape = shape_of(a);
    if dims.len() == shape.len() {
        let indices = flat_indices(&shape, dims)?;
        let values = pick(&a.values, &indices);
        return Ok(match &a.dimensions {
            Some(_) => {
                let new_shape: Vec<u32> = shape
                    .iter()
                    .zip(dims)
                    .map(|(len, (lo, hi))| {
                        let hi = (*hi).min(u32::try_from(*len).unwrap_or(u32::MAX).saturating_sub(1));
                        hi.saturating_sub(*lo) + 1
                    })
                    .collect();
                VariantArray::with_dimensions(values, new_shape)
                    .map(|x| Variant::Array(Box::new(x)))
                    .map_err(|_| StatusCode::BAD_INTERNAL_ERROR)?
            }
            None => Variant::Array(Box::new(VariantArray::new(values))),
        });
    }
    // 1-D array of strings / byte strings with a second range on the elements
    if let ([first, second], None) = (dims, &a.dimensions) {
        let indices = flat_indices(&shape, std::slice::from_ref(first))?;
        let values = pick(&a.values, &indices);
        let values = match values {
            ArrayValues::String(v) => ArrayValues::String(
                v.iter()
                    .map(|s| substring(s, *second).unwrap_or_else(|_| UaString::from("")))
                    .collect(),
            ),
            ArrayValues::ByteString(v) => ArrayValues::ByteString(
                v.iter()
                    .map(|b| subbytes(b, *second).unwrap_or_else(|_| ByteString::from(Vec::new())))
                    .collect(),
            ),
            _ => return Err(StatusCode::BAD_INDEX_RANGE_INVALID),
        };
        return Ok(Variant::Array(Box::new(VariantArray::new(values))));
    }
    Err(StatusCode::BAD_INDEX_RANGE_INVALID)
}

macro_rules! for_all_arrays {
    ($m:ident) => {
        $m!(
            Boolean,
            SByte,
            Byte,
            Int16,
            UInt16,
            Int32,
            UInt32,
            Int64,
            UInt64,
            Float,
            Double,
            String,
            DateTime,
            Guid,
            ByteString,
            XmlElement,
            NodeId,
            ExpandedNodeId,
            StatusCode,
            QualifiedName,
            LocalizedText,
            ExtensionObject,
            DataValue,
            Variant,
            DiagnosticInfo
        )
    };
}

fn pick(values: &ArrayValues, indices: &[usize]) -> ArrayValues {
    macro_rules! arms {
        ($($v:ident),*) => {
            match values {
                $(ArrayValues::$v(x) => ArrayValues::$v(indices.iter().filter_map(|&i| x.get(i).cloned()).collect()),)*
            }
        };
    }
    for_all_arrays!(arms)
}

fn put(dst: &mut ArrayValues, src: &ArrayValues, indices: &[usize]) -> Result<(), StatusCode> {
    macro_rules! arms {
        ($($v:ident),*) => {
            match (dst, src) {
                $((ArrayValues::$v(d), ArrayValues::$v(s)) => {
                    for (i, v) in indices.iter().zip(s) {
                        *d.get_mut(*i).ok_or(StatusCode::BAD_INDEX_RANGE_NO_DATA)? = v.clone();
                    }
                    Ok(())
                })*
                _ => Err(StatusCode::BAD_TYPE_MISMATCH),
            }
        };
    }
    for_all_arrays!(arms)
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

    /// Issue 27: a value with the right number of elements in another shape.
    #[test]
    fn write_needs_the_shape_of_the_range() {
        let matrix = |rows, columns| {
            let values = ArrayValues::Int32(vec![7; (rows * columns) as usize]);
            let array = VariantArray::with_dimensions(values, vec![rows, columns]).unwrap();
            Variant::Array(Box::new(array))
        };
        let range = IndexRange::parse("0:1,0:1").unwrap().unwrap();
        let target = matrix(3, 3);
        assert!(range.write(&target, &matrix(2, 2)).is_ok());
        let flat = Variant::Array(Box::new(VariantArray::new(ArrayValues::Int32(vec![7; 4]))));
        for other in [matrix(1, 4), flat] {
            assert_eq!(
                range.write(&target, &other),
                Err(StatusCode::BAD_INDEX_RANGE_INVALID)
            );
        }
    }

    #[test]
    fn parse_ranges() {
        assert_eq!(IndexRange::parse("").unwrap(), None);
        assert_eq!(IndexRange::parse("2").unwrap().unwrap().dimensions, vec![(2, 2)]);
        assert_eq!(
            IndexRange::parse("1:3,0:1").unwrap().unwrap().dimensions,
            vec![(1, 3), (0, 1)]
        );
        for bad in ["3:1", "1:1", "a", "-1", "1:", ":2", "1,,2", " 1"] {
            assert_eq!(
                IndexRange::parse(bad),
                Err(StatusCode::BAD_INDEX_RANGE_INVALID),
                "{bad}"
            );
        }
    }

    #[test]
    fn read_and_write_arrays() {
        let v = Variant::from(vec![0i32, 1, 2, 3, 4]);
        let r = IndexRange::parse("1:3").unwrap().unwrap();
        assert_eq!(r.read(&v).unwrap(), Variant::from(vec![1i32, 2, 3]));
        let r2 = IndexRange::parse("3:9").unwrap().unwrap();
        assert_eq!(r2.read(&v).unwrap(), Variant::from(vec![3i32, 4]));
        let out = IndexRange::parse("10").unwrap().unwrap();
        assert_eq!(out.read(&v), Err(StatusCode::BAD_INDEX_RANGE_NO_DATA));
        let w = r.write(&v, &Variant::from(vec![9i32, 9, 9])).unwrap();
        assert_eq!(w, Variant::from(vec![0i32, 9, 9, 9, 4]));
        assert_eq!(
            r.write(&v, &Variant::from(vec![9i32])),
            Err(StatusCode::BAD_INDEX_RANGE_INVALID)
        );
        assert_eq!(
            r2.write(&v, &Variant::from(vec![1i32, 2, 3, 4, 5, 6, 7])),
            Err(StatusCode::BAD_INDEX_RANGE_NO_DATA)
        );
    }

    #[test]
    fn strings_and_matrices() {
        let s = Variant::from("hello");
        assert_eq!(
            IndexRange::parse("1:3").unwrap().unwrap().read(&s).unwrap(),
            Variant::from("ell")
        );
        let m = Variant::matrix(ArrayValues::Int32(vec![1, 2, 3, 4, 5, 6]), vec![2, 3]).unwrap();
        let r = IndexRange::parse("1,0:1").unwrap().unwrap();
        assert_eq!(
            r.read(&m).unwrap(),
            Variant::matrix(ArrayValues::Int32(vec![4, 5]), vec![1, 2]).unwrap()
        );
        let arr = Variant::from(vec!["abc", "defg"]);
        let r = IndexRange::parse("1,1:2").unwrap().unwrap();
        assert_eq!(r.read(&arr).unwrap(), Variant::from(vec!["ef"]));
    }
}
