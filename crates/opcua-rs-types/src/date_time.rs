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
