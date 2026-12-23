//! Numeric view of variants: exact comparison and conversion back to the source data type.

use std::cmp::Ordering;

use opcua_rs_types::Variant;

/// A numeric value. Integers keep their full precision (64-bit counters do not fit in `f64`).
#[derive(Debug, Clone, Copy)]
pub(crate) enum Num {
    Int(i128),
    Float(f64),
}

impl Num {
    /// The numeric value of a scalar (Boolean counts as 0 / 1). `None` for other types and NaN.
    pub fn of(v: &Variant) -> Option<Num> {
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
            Variant::Float(x) if !x.is_nan() => Num::Float(f64::from(*x)),
            Variant::Double(x) if !x.is_nan() => Num::Float(*x),
            _ => return None,
        })
    }

    #[allow(clippy::cast_precision_loss)]
    pub fn as_f64(self) -> f64 {
        match self {
            Num::Int(i) => i as f64,
            Num::Float(f) => f,
        }
    }

    pub fn is_zero(self) -> bool {
        match self {
            Num::Int(i) => i == 0,
            Num::Float(f) => f == 0.0,
        }
    }

    pub fn cmp(self, other: Num) -> Ordering {
        match (self, other) {
            (Num::Int(a), Num::Int(b)) => a.cmp(&b),
            // NaN never gets here (see `of`)
            _ => self
                .as_f64()
                .partial_cmp(&other.as_f64())
                .unwrap_or(Ordering::Equal),
        }
    }

    /// `self - other`.
    pub fn minus(self, other: Num) -> Num {
        match (self, other) {
            // no overflow: the operands come from integers of at most 64 bits
            (Num::Int(a), Num::Int(b)) => Num::Int(a.saturating_sub(b)),
            _ => Num::Float(self.as_f64() - other.as_f64()),
        }
    }

    /// This number in the data type of `like` ("Same as Source"). `None` when it does not fit
    /// (a negative Delta of an unsigned counter).
    pub fn into_variant_like(self, like: &Variant) -> Option<Variant> {
        fn int(n: Num) -> Option<i128> {
            match n {
                Num::Int(i) => Some(i),
                Num::Float(f) if f.is_finite() && f.abs() < 1e30 => {
                    #[allow(clippy::cast_possible_truncation)]
                    let i = f.round() as i128;
                    Some(i)
                }
                Num::Float(_) => None,
            }
        }
        Some(match like {
            Variant::Boolean(_) => Variant::Boolean(!self.is_zero()),
            Variant::SByte(_) => Variant::SByte(int(self)?.try_into().ok()?),
            Variant::Byte(_) => Variant::Byte(int(self)?.try_into().ok()?),
            Variant::Int16(_) => Variant::Int16(int(self)?.try_into().ok()?),
            Variant::UInt16(_) => Variant::UInt16(int(self)?.try_into().ok()?),
            Variant::Int32(_) => Variant::Int32(int(self)?.try_into().ok()?),
            Variant::UInt32(_) => Variant::UInt32(int(self)?.try_into().ok()?),
            Variant::Int64(_) => Variant::Int64(int(self)?.try_into().ok()?),
            Variant::UInt64(_) => Variant::UInt64(int(self)?.try_into().ok()?),
            #[allow(clippy::cast_possible_truncation)]
            Variant::Float(_) => Variant::Float(self.as_f64() as f32),
            Variant::Double(_) => Variant::Double(self.as_f64()),
            _ => return None,
        })
    }
}

/// `true` for the types a sloped line can be drawn between (Boolean is always stepped).
pub(crate) fn can_slope(v: &Variant) -> bool {
    !matches!(v, Variant::Boolean(_)) && Num::of(v).is_some()
}
