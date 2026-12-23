//! The aggregates of OPC 10000-13 (port of node-opcua-aggregates, extended to every standard
//! aggregate), as pure functions over sorted [`DataValue`] slices.
//!
//! * [`Series`]: the raw points and the extent of the archive;
//! * [`IntervalGrid`]: the intervals of a request (both time directions);
//! * [`compute_interval`] / [`compute`]: one interval / a whole request;
//! * [`value_at`]: the interpolated value at a time (ReadAtTime).
//!
//! The results follow the normative text of Part 13 (1.05.07) and are checked against its
//! Annex A examples; the few rows where the examples contradict the text or each other are
//! listed in `docs/API-history.md`.

mod bounds;
mod engine;
mod value;

use opcua_rs_types::{AggregateConfiguration, DataValue, DateTime, NodeId, ObjectId, StatusCode};

pub use engine::{compute, compute_annotation_count, compute_interval, value_at};

/// InfoType = DataValue: the historian bits below are valid (Part 4 §7.39).
pub const INFO_TYPE_DATA_VALUE: u16 = 0x0400;
/// Historian bit: calculated value.
pub const HISTORIAN_CALCULATED: u16 = 0x0001;
/// Historian bit: interpolated value.
pub const HISTORIAN_INTERPOLATED: u16 = 0x0002;
/// Historian bit: the interval is incomplete.
pub const HISTORIAN_PARTIAL: u16 = 0x0004;
/// Historian bit: a raw value hides other values (modified history) at the same timestamp.
pub const HISTORIAN_EXTRA_DATA: u16 = 0x0008;
/// Historian bit: several values match the aggregate criteria.
pub const HISTORIAN_MULTI_VALUE: u16 = 0x0010;

macro_rules! aggregates {
    ($($name:ident => $id:ident, $doc:literal;)*) => {
        /// A standard aggregate function (Part 13 §5.4.3).
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum AggregateType {
            $(#[doc = $doc] $name,)*
        }

        impl AggregateType {
            /// Every supported aggregate.
            pub const ALL: &'static [AggregateType] = &[$(AggregateType::$name,)*];

            /// The AggregateFunction object of namespace 0.
            pub fn object_id(self) -> ObjectId {
                match self { $(Self::$name => ObjectId::$id,)* }
            }

            /// Browse name, e.g. `"TimeAverage2"`.
            pub fn name(self) -> &'static str {
                match self { $(Self::$name => stringify!($name),)* }
            }
        }
    };
}

aggregates! {
    Interpolative => AggregateFunction_Interpolative, "Interpolated value at the start of the interval.";
    Average => AggregateFunction_Average, "Average of the good raw values.";
    TimeAverage => AggregateFunction_TimeAverage, "Time weighted average, interpolated bounds, always sloped.";
    TimeAverage2 => AggregateFunction_TimeAverage2, "Time weighted average, simple bounds.";
    Total => AggregateFunction_Total, "`TimeAverage` × duration in seconds.";
    Total2 => AggregateFunction_Total2, "`TimeAverage2` × duration of the non-bad data in seconds.";
    Minimum => AggregateFunction_Minimum, "Minimum good raw value.";
    Maximum => AggregateFunction_Maximum, "Maximum good raw value.";
    MinimumActualTime => AggregateFunction_MinimumActualTime, "`Minimum`, with the time of the value.";
    MaximumActualTime => AggregateFunction_MaximumActualTime, "`Maximum`, with the time of the value.";
    Range => AggregateFunction_Range, "`Maximum` - `Minimum`.";
    Minimum2 => AggregateFunction_Minimum2, "Minimum including the simple bounds.";
    Maximum2 => AggregateFunction_Maximum2, "Maximum including the simple bounds.";
    MinimumActualTime2 => AggregateFunction_MinimumActualTime2, "`Minimum2`, with the time of the value.";
    MaximumActualTime2 => AggregateFunction_MaximumActualTime2, "`Maximum2`, with the time of the value.";
    Range2 => AggregateFunction_Range2, "`Maximum2` - `Minimum2`.";
    AnnotationCount => AggregateFunction_AnnotationCount, "Number of annotations.";
    Count => AggregateFunction_Count, "Number of good raw values.";
    DurationInStateZero => AggregateFunction_DurationInStateZero, "Time (ms) spent at zero / false.";
    DurationInStateNonZero => AggregateFunction_DurationInStateNonZero, "Time (ms) spent at non-zero / true.";
    NumberOfTransitions => AggregateFunction_NumberOfTransitions, "Number of value changes.";
    Start => AggregateFunction_Start, "Earliest raw value.";
    End => AggregateFunction_End, "Latest raw value.";
    Delta => AggregateFunction_Delta, "Latest - earliest good raw value.";
    StartBound => AggregateFunction_StartBound, "Simple bounding value at the start.";
    EndBound => AggregateFunction_EndBound, "Simple bounding value at the end.";
    DeltaBounds => AggregateFunction_DeltaBounds, "`EndBound` - `StartBound`.";
    DurationGood => AggregateFunction_DurationGood, "Time (ms) with a good status.";
    DurationBad => AggregateFunction_DurationBad, "Time (ms) with a bad status.";
    PercentGood => AggregateFunction_PercentGood, "`DurationGood` in percent of the interval.";
    PercentBad => AggregateFunction_PercentBad, "`DurationBad` in percent of the interval.";
    WorstQuality => AggregateFunction_WorstQuality, "Worst status of the raw values.";
    WorstQuality2 => AggregateFunction_WorstQuality2, "Worst status including the simple bounds.";
    StandardDeviationSample => AggregateFunction_StandardDeviationSample, "Standard deviation (n - 1).";
    VarianceSample => AggregateFunction_VarianceSample, "Variance (n - 1).";
    StandardDeviationPopulation => AggregateFunction_StandardDeviationPopulation, "Standard deviation (n).";
    VariancePopulation => AggregateFunction_VariancePopulation, "Variance (n).";
}

impl AggregateType {
    /// From the NodeId used in `ReadProcessedDetails.aggregateType`.
    pub fn from_node_id(id: &NodeId) -> Option<Self> {
        if id.namespace != 0 {
            return None;
        }
        Self::ALL.iter().copied().find(|a| a.object_id().node_id() == *id)
    }

    /// The NodeId used in `ReadProcessedDetails.aggregateType`.
    pub fn node_id(self) -> NodeId {
        self.object_id().node_id()
    }

    /// `true` when the aggregate only makes sense for scalar numeric (or Boolean) values
    /// (Part 13 Table 50).
    pub fn needs_numeric(self) -> bool {
        !matches!(
            self,
            Self::Interpolative
                | Self::AnnotationCount
                | Self::Count
                | Self::Start
                | Self::End
                | Self::StartBound
                | Self::EndBound
                | Self::DurationGood
                | Self::DurationBad
                | Self::PercentGood
                | Self::PercentBad
                | Self::WorstQuality
                | Self::WorstQuality2
        )
    }
}

/// AggregateConfiguration plus the `Stepped` property of the variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AggregateOptions {
    /// Uncertain values count as Bad (default `true`).
    pub treat_uncertain_as_bad: bool,
    /// Minimum percentage of bad data making the result Bad (default 100).
    pub percent_data_bad: u8,
    /// Minimum percentage of good data making the result Good (default 100).
    pub percent_data_good: u8,
    /// Extrapolate after the end of data along the last slope instead of holding the last
    /// value (default `false`).
    pub use_sloped_extrapolation: bool,
    /// The variable is stepped: hold the previous value instead of drawing a line between
    /// points (default `false`; Boolean and non-numeric values are always stepped).
    pub stepped: bool,
}

impl Default for AggregateOptions {
    fn default() -> Self {
        Self {
            treat_uncertain_as_bad: true,
            percent_data_bad: 100,
            percent_data_good: 100,
            use_sloped_extrapolation: false,
            stepped: false,
        }
    }
}

impl AggregateOptions {
    /// These options with the per-request overrides of `c`, unless it asks for the server
    /// defaults (`UseServerCapabilitiesDefaults`).
    pub fn with_configuration(self, c: &AggregateConfiguration) -> Self {
        if c.use_server_capabilities_defaults {
            return self;
        }
        Self {
            treat_uncertain_as_bad: c.treat_uncertain_as_bad,
            percent_data_bad: c.percent_data_bad,
            percent_data_good: c.percent_data_good,
            use_sloped_extrapolation: c.use_sloped_extrapolation,
            stepped: self.stepped,
        }
    }

    /// Checks the percentages (§4.2.1.2): both at most 100 and
    /// `PercentDataGood >= 100 - PercentDataBad`, else `BadAggregateInvalidInputs`.
    pub fn validate(&self) -> Result<(), StatusCode> {
        let (good, bad) = (self.percent_data_good, self.percent_data_bad);
        if good > 100 || bad > 100 || u16::from(good) + u16::from(bad) < 100 {
            return Err(StatusCode::BAD_AGGREGATE_INVALID_INPUTS);
        }
        Ok(())
    }
}

pub(crate) fn time_of(dv: &DataValue) -> i64 {
    dv.source_timestamp.unwrap_or(DateTime::MIN).ticks()
}

/// Raw points of a variable, sorted by source timestamp (ascending, unique), and the extent of
/// its archive.
///
/// The points may be a window of the archive ([`with_extent`](Self::with_extent)); to get the
/// same results as with the complete archive the window must hold, besides the points of the
/// interval, the two previous non-bad points and the next non-bad one.
#[derive(Debug, Clone, Copy)]
pub struct Series<'a> {
    pub(crate) points: &'a [DataValue],
    /// First and last times holding data (`BadNoData` markers excluded), in ticks.
    pub(crate) extent: Option<(i64, i64)>,
}

impl<'a> Series<'a> {
    /// A complete archive.
    pub fn new(points: &'a [DataValue]) -> Self {
        let data = |dv: &&DataValue| dv.status().code() != StatusCode::BAD_NO_DATA;
        let first = points.iter().find(data).map(time_of);
        let last = points.iter().rev().find(data).map(time_of);
        Self {
            points,
            extent: first.zip(last),
        }
    }

    /// A window of an archive whose data starts at `first` and ends at `last`.
    pub fn with_extent(points: &'a [DataValue], first: DateTime, last: DateTime) -> Self {
        Self {
            points,
            extent: Some((first.ticks(), last.ticks())),
        }
    }

    /// The points.
    pub fn points(&self) -> &'a [DataValue] {
        self.points
    }

    /// Index of the first point at or after `t`.
    pub(crate) fn index_at(&self, t: i64) -> usize {
        self.points.partition_point(|p| time_of(p) < t)
    }
}

/// One interval of a request. `start > end` when time flows backwards: the later time is then
/// included and the earlier one excluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Interval {
    /// Start time (timestamp of the result), included.
    pub start: DateTime,
    /// End time, excluded.
    pub end: DateTime,
    /// The interval is shorter than the processing interval (last interval of an uneven range).
    pub truncated: bool,
}

/// The intervals generated from startTime, endTime and ProcessingInterval (§5.4.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntervalGrid {
    start: i64,
    end: i64,
    /// Always > 0.
    step: i64,
    count: u64,
}

impl IntervalGrid {
    /// `processing_interval` in ms; 0 (or more than the range) gives a single interval.
    ///
    /// Errors with `BadInvalidArgument` when both times are equal or the interval is negative,
    /// not finite or below the 100 ns resolution.
    pub fn new(start: DateTime, end: DateTime, processing_interval: f64) -> Result<Self, StatusCode> {
        let invalid = StatusCode::BAD_INVALID_ARGUMENT;
        let (s, e) = (start.ticks(), end.ticks());
        // ticks are in 0..=i64::MAX: no overflow
        let range = s.abs_diff(e);
        if range == 0 || !processing_interval.is_finite() || processing_interval < 0.0 {
            return Err(invalid);
        }
        let ticks = processing_interval * 10_000.0;
        #[allow(
            clippy::cast_precision_loss,
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss
        )]
        let step = if processing_interval == 0.0 || ticks >= range as f64 {
            range
        } else {
            ticks.round() as u64
        };
        if step == 0 {
            return Err(invalid);
        }
        Ok(Self {
            start: s,
            end: e,
            step: i64::try_from(step).map_err(|_| invalid)?,
            count: range.div_ceil(step),
        })
    }

    /// Number of intervals (at least 1).
    pub fn count(&self) -> u64 {
        self.count
    }

    /// The `i`-th interval, in request order.
    pub fn get(&self, i: u64) -> Option<Interval> {
        if i >= self.count {
            return None;
        }
        let offset = i64::try_from(i).ok()?.checked_mul(self.step)?;
        let forward = self.start <= self.end;
        let (a, b) = if forward {
            let a = self.start.checked_add(offset)?;
            (a, a.saturating_add(self.step).min(self.end))
        } else {
            let a = self.start.checked_sub(offset)?;
            (a, a.saturating_sub(self.step).max(self.end))
        };
        Some(Interval {
            start: DateTime::from_ticks(a),
            end: DateTime::from_ticks(b),
            truncated: a.abs_diff(b) < self.step.unsigned_abs(),
        })
    }

    /// The intervals, in request order.
    pub fn iter(&self) -> impl Iterator<Item = Interval> + '_ {
        (0..self.count).map_while(|i| self.get(i))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    fn t(ms: i64) -> DateTime {
        DateTime::from_unix_millis(ms)
    }

    #[test]
    fn grid() {
        let g = IntervalGrid::new(t(0), t(100), 30.0).unwrap();
        let v: Vec<_> = g.iter().collect();
        assert_eq!(v.len(), 4);
        assert_eq!((v[3].start, v[3].end, v[3].truncated), (t(90), t(100), true));
        assert!(!v[2].truncated);
        let g = IntervalGrid::new(t(100), t(0), 50.0).unwrap();
        let v: Vec<_> = g.iter().collect();
        assert_eq!(v.len(), 2);
        assert_eq!((v[0].start, v[0].end), (t(100), t(50)));
        assert_eq!((v[1].start, v[1].end), (t(50), t(0)));
        for i in [0.0, 100.0, 1e300] {
            let g = IntervalGrid::new(t(0), t(100), i).unwrap();
            assert_eq!(g.count(), 1);
            assert!(!g.get(0).unwrap().truncated);
        }
        for i in [-1.0, f64::NAN, f64::INFINITY, 1e-9] {
            assert!(IntervalGrid::new(t(0), t(100), i).is_err(), "{i}");
        }
        assert!(IntervalGrid::new(t(1), t(1), 1.0).is_err());
        // extreme range: no overflow
        let g = IntervalGrid::new(DateTime::MIN, DateTime::MAX, 0.0001).unwrap();
        assert!(g.get(g.count() - 1).is_some());
        assert!(g.get(g.count()).is_none());
    }

    #[test]
    fn node_ids() {
        assert_eq!(AggregateType::ALL.len(), 37);
        for a in AggregateType::ALL {
            assert_eq!(AggregateType::from_node_id(&a.node_id()), Some(*a));
        }
        assert_eq!(AggregateType::from_node_id(&NodeId::numeric(1, 2342)), None);
    }

    #[test]
    fn percentages() {
        let o = |good, bad| AggregateOptions {
            percent_data_good: good,
            percent_data_bad: bad,
            ..Default::default()
        };
        assert!(o(100, 100).validate().is_ok());
        assert!(o(50, 50).validate().is_ok());
        assert!(o(0, 80).validate().is_err());
        assert!(o(101, 100).validate().is_err());
    }
}
