//! `DateTime` built-in type (Part 6, §5.2.2.5). Port of node-opcua `node-opcua-date-time`.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::BufMut;

use crate::encoding::{BinaryDecode, BinaryEncode, Decoder, EncodingResult, write_bytes};

/// An OPC UA `DateTime`: number of 100 ns intervals since 1601-01-01T00:00:00Z.
///
/// Values are kept normalized as the specification requires: anything at or before
/// 1601-01-01 becomes [`DateTime::MIN`] (ticks 0, also the "null" date) and anything at or
/// after 9999-12-31T23:59:59Z becomes [`DateTime::MAX`] (`i64::MAX` ticks).
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DateTime(i64);

impl DateTime {
    /// 100 ns ticks per second.
    pub const TICKS_PER_SECOND: i64 = 10_000_000;
    /// 100 ns ticks per millisecond.
    pub const TICKS_PER_MILLISECOND: i64 = 10_000;
    /// Ticks of 1970-01-01T00:00:00Z.
    pub const UNIX_EPOCH_TICKS: i64 = 116_444_736_000_000_000;
    /// Ticks of 9999-12-31T23:59:59Z; this and later values are encoded as `i64::MAX`.
    pub const MAX_TICKS: i64 = 2_650_467_743_990_000_000;
    /// The minimum (and null) date, 1601-01-01T00:00:00Z.
    pub const MIN: DateTime = DateTime(0);
    /// The maximum date.
    pub const MAX: DateTime = DateTime(i64::MAX);

    /// The null date (equal to [`DateTime::MIN`]).
    pub const fn null() -> Self {
        Self::MIN
    }

    /// `true` for the null date.
    pub const fn is_null(&self) -> bool {
        self.0 == 0
    }

    /// Build from raw ticks, normalizing out-of-range values.
    pub const fn from_ticks(ticks: i64) -> Self {
        if ticks <= 0 {
            Self::MIN
        } else if ticks >= Self::MAX_TICKS {
            Self::MAX
        } else {
            Self(ticks)
        }
    }

    /// Raw ticks.
    pub const fn ticks(&self) -> i64 {
        self.0
    }

    /// The current time.
    pub fn now() -> Self {
        Self::from(SystemTime::now())
    }

    /// Build from milliseconds since the Unix epoch.
    pub fn from_unix_millis(ms: i64) -> Self {
        Self::from_ticks(
            ms.saturating_mul(Self::TICKS_PER_MILLISECOND)
                .saturating_add(Self::UNIX_EPOCH_TICKS),
        )
    }

    /// Milliseconds since the Unix epoch (negative before 1970).
    pub fn to_unix_millis(&self) -> i64 {
        (self.0 - Self::UNIX_EPOCH_TICKS).div_euclid(Self::TICKS_PER_MILLISECOND)
    }

    /// Convert to a [`SystemTime`]. [`DateTime::MAX`] maps to 9999-12-31T23:59:59Z.
    ///
    /// Returns `None` only if the platform cannot represent the date.
    pub fn to_system_time(&self) -> Option<SystemTime> {
        let ticks = self.0.min(Self::MAX_TICKS);
        let rel = ticks - Self::UNIX_EPOCH_TICKS;
        let abs = rel.unsigned_abs();
        let ticks_per_s = Self::TICKS_PER_SECOND.unsigned_abs();
        let d = Duration::new(abs / ticks_per_s, u32::try_from((abs % ticks_per_s) * 100).ok()?);
        if rel >= 0 {
            UNIX_EPOCH.checked_add(d)
        } else {
            UNIX_EPOCH.checked_sub(d)
        }
    }

    /// Split into (year, month, day, hour, minute, second, ticks within the second).
    fn civil(&self) -> (i64, u32, u32, u32, u32, u32, i64) {
        let ticks = self.0.min(Self::MAX_TICKS);
        let secs = ticks.div_euclid(Self::TICKS_PER_SECOND);
        let frac = ticks.rem_euclid(Self::TICKS_PER_SECOND);
        // days since 1601-01-01, shifted to days since 1970-01-01
        let days_1601 = secs.div_euclid(86_400);
        let sod = secs.rem_euclid(86_400);
        let z = days_1601 - 134_774 + 719_468; // days since 0000-03-01
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = yoe + era * 400 + i64::from(m <= 2);
        let to_u32 = |v: i64| u32::try_from(v).unwrap_or(0);
        (
            y,
            to_u32(m),
            to_u32(d),
            to_u32(sod / 3600),
            to_u32((sod % 3600) / 60),
            to_u32(sod % 60),
            frac,
        )
    }
}

impl From<SystemTime> for DateTime {
    fn from(t: SystemTime) -> Self {
        let ticks = match t.duration_since(UNIX_EPOCH) {
            Ok(d) => duration_ticks(d).saturating_add(Self::UNIX_EPOCH_TICKS),
            Err(e) => Self::UNIX_EPOCH_TICKS.saturating_sub(duration_ticks(e.duration())),
        };
        Self::from_ticks(ticks)
    }
}

fn duration_ticks(d: Duration) -> i64 {
    let secs = i64::try_from(d.as_secs()).unwrap_or(i64::MAX);
    secs.saturating_mul(DateTime::TICKS_PER_SECOND)
        .saturating_add(i64::from(d.subsec_nanos() / 100))
}

impl fmt::Display for DateTime {
    /// ISO 8601 in UTC, e.g. `2014-01-02T15:00:00.000Z` (7 fractional digits when the value
    /// is not a whole number of milliseconds).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (y, mo, d, h, mi, s, frac) = self.civil();
        write!(f, "{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}")?;
        if frac % Self::TICKS_PER_MILLISECOND == 0 {
            write!(f, ".{:03}Z", frac / Self::TICKS_PER_MILLISECOND)
        } else {
            write!(f, ".{frac:07}Z")
        }
    }
}

impl DateTime {
    /// Parse an ISO 8601 / RFC 3339 date-time: `YYYY-MM-DDTHH:MM:SS[.fraction](Z|±HH:MM)`
    /// (fraction digits beyond 100 ns are ignored). Dates at or before 1601-01-01 give
    /// [`DateTime::MIN`], dates at or after 9999-12-31T23:59:59Z give [`DateTime::MAX`]
    /// (Part 6, §5.4.2.6). Returns `None` for malformed input.
    pub fn parse_iso8601(s: &str) -> Option<Self> {
        let b = s.as_bytes();
        let num = |from: usize, len: usize| -> Option<i64> {
            let part = b.get(from..from.checked_add(len)?)?;
            if !part.iter().all(u8::is_ascii_digit) {
                return None;
            }
            part.iter()
                .try_fold(0i64, |acc, &d| Some(acc * 10 + i64::from(d - b'0')))
        };
        let sep = |at: usize, c: &[u8]| b.get(at).is_some_and(|x| c.contains(x));
        let year = num(0, 4)?;
        if !sep(4, b"-") || !sep(7, b"-") || !sep(10, b"Tt") || !sep(13, b":") || !sep(16, b":") {
            return None;
        }
        let month = num(5, 2)?;
        let day = num(8, 2)?;
        let hour = num(11, 2)?;
        let minute = num(14, 2)?;
        let second = num(17, 2)?;
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let month_days = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => return None,
        };
        if !(1..=month_days).contains(&day) || hour > 23 || minute > 59 || second > 60 {
            return None;
        }
        let mut i = 19;
        let mut frac_ticks = 0i64;
        if sep(i, b".,") {
            i += 1;
            let start = i;
            while b.get(i).is_some_and(u8::is_ascii_digit) {
                if i - start < 7 {
                    frac_ticks = frac_ticks * 10 + i64::from(b.get(i).copied().unwrap_or(b'0') - b'0');
                }
                i += 1;
            }
            let digits = i - start;
            if digits == 0 {
                return None;
            }
            for _ in digits..7 {
                frac_ticks *= 10;
            }
        }
        let offset_secs = match b.get(i) {
            Some(b'Z' | b'z') if i + 1 == b.len() => 0,
            Some(&c @ (b'+' | b'-')) => {
                let oh = num(i + 1, 2)?;
                let (om, end) = if sep(i + 3, b":") {
                    (num(i + 4, 2)?, i + 6)
                } else {
                    (num(i + 3, 2)?, i + 5)
                };
                if end != b.len() || oh > 23 || om > 59 {
                    return None;
                }
                let o = oh * 3600 + om * 60;
                if c == b'-' { -o } else { o }
            }
            _ => return None,
        };
        // days since 1970-01-01 (H. Hinnant's days_from_civil)
        let (y, m) = if month <= 2 {
            (year - 1, month + 9)
        } else {
            (year, month - 3)
        };
        let era = y.div_euclid(400);
        let yoe = y.rem_euclid(400);
        let doy = (153 * m + 2) / 5 + day - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146_097 + doe - 719_468;
        let secs = days * 86_400 + hour * 3600 + minute * 60 + second - offset_secs;
        let ticks = i128::from(secs) * i128::from(Self::TICKS_PER_SECOND)
            + i128::from(frac_ticks)
            + i128::from(Self::UNIX_EPOCH_TICKS);
        let ticks = i64::try_from(ticks.clamp(i128::from(i64::MIN), i128::from(i64::MAX))).ok()?;
        Some(Self::from_ticks(ticks))
    }
}

impl std::str::FromStr for DateTime {
    type Err = crate::ParseError;

    /// See [`DateTime::parse_iso8601`].
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_iso8601(s).ok_or(crate::ParseError::InvalidSyntax)
    }
}

impl fmt::Debug for DateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DateTime({self})")
    }
}

impl BinaryEncode for DateTime {
    fn byte_len(&self) -> usize {
        8
    }
    fn encode<B: BufMut + ?Sized>(&self, buf: &mut B) -> EncodingResult<()> {
        write_bytes(buf, &Self::from_ticks(self.0).0.to_le_bytes())
    }
}

impl BinaryDecode for DateTime {
    fn decode(dec: &mut Decoder<'_>) -> EncodingResult<Self> {
        Ok(Self::from_ticks(i64::decode(dec)?))
    }
}
