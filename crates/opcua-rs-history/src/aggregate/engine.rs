//! Computation of one aggregate over one interval.

use std::cmp::Ordering;

use opcua_rs_types::{DataValue, DateTime, StatusCode, Variant};

use super::bounds::{Bound, is_bad};
use super::value::{Num, can_slope};
use super::{
    AggregateOptions, AggregateType, HISTORIAN_CALCULATED, HISTORIAN_INTERPOLATED, HISTORIAN_MULTI_VALUE,
    HISTORIAN_PARTIAL, INFO_TYPE_DATA_VALUE, Interval, IntervalGrid, Series, time_of,
};

/// Time resolution used for the effective end of an interval (§5.4.2.4): 1 ms.
const RESOLUTION: i64 = DateTime::TICKS_PER_MILLISECOND;

/// Computes an aggregate over every interval of a request (ReadProcessed without limits: use
/// [`IntervalGrid`] and [`compute_interval`] to bound the output).
///
/// `processing_interval` is in ms, 0 for a single interval. Errors: `BadInvalidArgument` (times
/// or interval), `BadAggregateInvalidInputs` (percentages).
pub fn compute(
    aggregate: AggregateType,
    series: &Series<'_>,
    start: DateTime,
    end: DateTime,
    processing_interval: f64,
    options: &AggregateOptions,
) -> Result<Vec<DataValue>, StatusCode> {
    options.validate()?;
    let grid = IntervalGrid::new(start, end, processing_interval)?;
    Ok(grid
        .iter()
        .map(|i| compute_interval(aggregate, series, &i, options))
        .collect())
}

/// Computes an aggregate over one interval. The result carries the timestamp required by the
/// aggregate as source timestamp and the historian bits in its status.
///
/// [`AggregateType::AnnotationCount`] needs the annotations, see [`compute_annotation_count`];
/// here it gives `BadAggregateNotSupported`.
pub fn compute_interval(
    aggregate: AggregateType,
    series: &Series<'_>,
    interval: &Interval,
    options: &AggregateOptions,
) -> DataValue {
    use AggregateType as A;
    let Some(c) = Calc::new(series, interval, options) else {
        // outside of the data
        if aggregate == A::Interpolative {
            return bound_result(
                interval,
                series.interpolated_bound(interval.start.ticks(), options),
                0,
                false,
            );
        }
        return no_data(interval);
    };
    match aggregate {
        A::Interpolative => bound_result(
            interval,
            series.interpolated_bound(interval.start.ticks(), options),
            0,
            false,
        ),
        A::Average => c.average(),
        A::TimeAverage => c.time_average(false),
        A::Total => c.time_average(true),
        A::TimeAverage2 => c.time_average2(false),
        A::Total2 => c.time_average2(true),
        A::Minimum => c.extreme(Ordering::Less).result(&c, false),
        A::Maximum => c.extreme(Ordering::Greater).result(&c, false),
        A::MinimumActualTime => c.extreme(Ordering::Less).result(&c, true),
        A::MaximumActualTime => c.extreme(Ordering::Greater).result(&c, true),
        A::Range => c.range(),
        A::Minimum2 => c.extreme2(Ordering::Less).result2(&c, false),
        A::Maximum2 => c.extreme2(Ordering::Greater).result2(&c, false),
        A::MinimumActualTime2 => c.extreme2(Ordering::Less).result2(&c, true),
        A::MaximumActualTime2 => c.extreme2(Ordering::Greater).result2(&c, true),
        A::Range2 => c.range2(),
        A::AnnotationCount => DataValue {
            status: Some(StatusCode::BAD_AGGREGATE_NOT_SUPPORTED),
            source_timestamp: Some(interval.start),
            ..Default::default()
        },
        A::Count => c.count(),
        A::DurationInStateZero => c.duration_in_state(true),
        A::DurationInStateNonZero => c.duration_in_state(false),
        A::NumberOfTransitions => c.transitions(),
        A::Start => c.raw(c.raw_points().first()),
        A::End => c.raw(c.raw_points().last()),
        A::Delta => c.delta(),
        A::StartBound => bound_result(
            interval,
            series.simple_bound(interval.start.ticks(), options),
            c.partial_bit(),
            false,
        ),
        A::EndBound => bound_result(
            interval,
            series.simple_bound(interval.end.ticks(), options),
            c.partial_bit(),
            true,
        ),
        A::DeltaBounds => c.delta_bounds(),
        A::DurationGood => c.duration_quality(true, false),
        A::DurationBad => c.duration_quality(false, false),
        A::PercentGood => c.duration_quality(true, true),
        A::PercentBad => c.duration_quality(false, true),
        A::WorstQuality => c.worst_quality(false),
        A::WorstQuality2 => c.worst_quality(true),
        A::StandardDeviationSample => c.deviation(true, true),
        A::VarianceSample => c.deviation(true, false),
        A::StandardDeviationPopulation => c.deviation(false, true),
        A::VariancePopulation => c.deviation(false, false),
    }
}

/// The AnnotationCount aggregate: `annotations` are the sorted times of the annotations,
/// `series` only gives the extent of the data.
pub fn compute_annotation_count(
    series: &Series<'_>,
    annotations: &[DateTime],
    interval: &Interval,
    options: &AggregateOptions,
) -> DataValue {
    let Some(c) = Calc::new(series, interval, options) else {
        return no_data(interval);
    };
    let from = annotations.partition_point(|t| c.before_interval(t.ticks()));
    let to = annotations.partition_point(|t| !c.after_interval(t.ticks()));
    c.calculated(
        Some(Variant::Int32(
            i32::try_from(to.saturating_sub(from)).unwrap_or(i32::MAX),
        )),
        StatusCode::GOOD,
    )
}

/// The value at `time` (ReadAtTime): the raw value when there is one, else a value interpolated
/// with the interpolated (or, with `simple_bounds`, simple) bounding value rules.
pub fn value_at(
    series: &Series<'_>,
    time: DateTime,
    simple_bounds: bool,
    options: &AggregateOptions,
) -> DataValue {
    let t = time.ticks();
    if let Some(p) = series.points.get(series.index_at(t)).filter(|p| time_of(p) == t) {
        return p.clone();
    }
    let b = if simple_bounds {
        series.simple_bound(t, options)
    } else {
        series.interpolated_bound(t, options)
    };
    let interval = Interval {
        start: time,
        end: time,
        truncated: false,
    };
    bound_result(&interval, b, 0, false)
}

fn no_data(i: &Interval) -> DataValue {
    result(i.start, None, StatusCode::BAD_NO_DATA, 0)
}

fn result(time: DateTime, value: Option<Variant>, status: StatusCode, bits: u16) -> DataValue {
    let status = if bits == 0 {
        status.code()
    } else {
        status.with_info_bits(bits | INFO_TYPE_DATA_VALUE)
    };
    DataValue {
        value: if status.is_bad() { None } else { value },
        status: (status != StatusCode::GOOD).then_some(status),
        source_timestamp: Some(time),
        ..Default::default()
    }
}

/// Interpolative, StartBound, EndBound and ReadAtTime results.
fn bound_result(i: &Interval, b: Bound, partial: u16, calculated: bool) -> DataValue {
    let location = match (b.status.is_bad(), calculated, b.raw) {
        (true, ..) => 0,
        (_, true, _) => HISTORIAN_CALCULATED,
        (_, _, true) => 0,
        (_, _, false) => HISTORIAN_INTERPOLATED,
    };
    result(i.start, b.value, b.status, location | partial)
}

/// A region between two consecutive points (or simple bounds) of an interval.
struct Region<'v> {
    duration: i64,
    /// Status and value of the point starting the region.
    status: StatusCode,
    value: Option<&'v Variant>,
    /// Value at the end of the region (`None`: hold `value`).
    end_value: Option<&'v Variant>,
    /// The region ends in a non-good value and the variable is sloped.
    uncertain_end: bool,
}

/// Accumulates durations for the time weighted status (§5.4.3.2).
#[derive(Default)]
struct TimeStatus {
    good: i64,
    bad: i64,
}

impl TimeStatus {
    fn add(&mut self, r: &Region<'_>, o: &AggregateOptions) {
        let uncertain = r.status.is_uncertain() || r.uncertain_end;
        if r.status.is_bad() || (uncertain && o.treat_uncertain_as_bad) {
            self.bad += r.duration;
        } else {
            self.good += r.duration;
        }
    }

    fn status(&self, o: &AggregateOptions) -> StatusCode {
        percent_status(self.good, self.bad, self.good + self.bad, o)
    }
}

#[allow(clippy::cast_precision_loss)]
fn percent_status(good: i64, bad: i64, total: i64, o: &AggregateOptions) -> StatusCode {
    if total <= 0 {
        return StatusCode::GOOD;
    }
    let percent = |n: i64| n as f64 * 100.0 / total as f64;
    // with a valid configuration both conditions hold only when
    // PercentDataGood = 100 - PercentDataBad: PercentDataGood wins (§4.2.1.2)
    if percent(good) >= f64::from(o.percent_data_good) {
        StatusCode::GOOD
    } else if percent(bad) >= f64::from(o.percent_data_bad) {
        StatusCode::BAD
    } else {
        StatusCode::UNCERTAIN_DATA_SUB_NORMAL
    }
}

#[allow(clippy::cast_precision_loss)]
fn millis(ticks: i64) -> f64 {
    ticks as f64 / DateTime::TICKS_PER_MILLISECOND as f64
}

/// Result of a minimum / maximum search.
#[derive(Default)]
struct Extreme {
    value: Option<(Num, Variant)>,
    time: i64,
    multiple: bool,
    /// Uncertain_DataSubNormal instead of Good.
    sub_normal: bool,
    /// Location bits when the value is a bound.
    location: Location,
    /// Status of the `2` variants.
    status: Option<StatusCode>,
    invalid: bool,
}

#[derive(Default, Clone, Copy, PartialEq)]
enum Location {
    #[default]
    Raw,
    Interpolated,
    /// A raw value at the (excluded) end time.
    RawEnd,
    InterpolatedEnd,
}

impl Extreme {
    fn consider(&mut self, v: &Variant, order: Ordering, time: i64, location: Location) {
        let Some(n) = Num::of(v) else {
            self.invalid = true;
            return;
        };
        match self.value.as_ref().map(|(best, _)| n.cmp(*best)) {
            Some(Ordering::Equal) => self.multiple = true,
            Some(o) if o != order => {}
            _ => {
                self.value = Some((n, v.clone()));
                self.time = time;
                self.multiple = false;
                self.location = location;
            }
        }
    }

    fn result(self, c: &Calc<'_>, actual_time: bool) -> DataValue {
        if self.invalid {
            return c.invalid();
        }
        let Some((_, value)) = self.value else {
            return no_data(c.interval);
        };
        let mut bits = c.partial_bit();
        if self.multiple {
            bits |= HISTORIAN_MULTI_VALUE;
        }
        let status = if self.sub_normal {
            StatusCode::UNCERTAIN_DATA_SUB_NORMAL
        } else {
            StatusCode::GOOD
        };
        if actual_time {
            // the result is the raw value itself
            return result(DateTime::from_ticks(self.time), Some(value), status, bits);
        }
        if self.sub_normal || self.time != c.interval.start.ticks() {
            bits |= HISTORIAN_CALCULATED;
        }
        result(c.interval.start, Some(value), status, bits)
    }

    fn result2(self, c: &Calc<'_>, actual_time: bool) -> DataValue {
        if self.invalid {
            return c.invalid();
        }
        let Some((_, value)) = self.value else {
            return no_data(c.interval);
        };
        let mut bits = c.partial_bit();
        if self.multiple {
            bits |= HISTORIAN_MULTI_VALUE;
        }
        bits |= match (self.location, actual_time) {
            (Location::Raw, true) => 0,
            (Location::Raw, false) if self.time == c.interval.start.ticks() => 0,
            (Location::Raw | Location::RawEnd, false) => HISTORIAN_CALCULATED,
            (Location::Interpolated | Location::InterpolatedEnd | Location::RawEnd, _) => {
                HISTORIAN_INTERPOLATED
            }
        };
        let status = self.status.unwrap_or(StatusCode::GOOD);
        let time = if actual_time {
            DateTime::from_ticks(self.time)
        } else {
            c.interval.start
        };
        result(time, Some(value), status, bits)
    }
}

/// An interval overlapping the data.
struct Calc<'a> {
    series: &'a Series<'a>,
    interval: &'a Interval,
    o: &'a AggregateOptions,
    /// Chronological limits, in ticks.
    early: i64,
    late: i64,
    forward: bool,
    data_start: i64,
    data_end: i64,
    /// Indexes of the raw points of the interval.
    from: usize,
    to: usize,
}

impl<'a> Calc<'a> {
    /// `None` when the interval does not overlap the data.
    fn new(series: &'a Series<'a>, interval: &'a Interval, o: &'a AggregateOptions) -> Option<Self> {
        let (data_start, data_end) = series.extent?;
        let (s, e) = (interval.start.ticks(), interval.end.ticks());
        let forward = s <= e;
        let (early, late) = if forward { (s, e) } else { (e, s) };
        // [early, late) or (early, late]
        let outside = if forward {
            late <= data_start || early > data_end
        } else {
            late < data_start || early >= data_end
        };
        if outside {
            return None;
        }
        let mut c = Self {
            series,
            interval,
            o,
            early,
            late,
            forward,
            data_start,
            data_end,
            from: 0,
            to: 0,
        };
        let points = series.points;
        // BadNoData markers around the data are not values
        c.from = points.partition_point(|p| c.before_interval(time_of(p)) || time_of(p) < data_start);
        c.to = points.partition_point(|p| !c.after_interval(time_of(p)) && time_of(p) <= data_end);
        Some(c)
    }

    fn before_interval(&self, t: i64) -> bool {
        if self.forward {
            t < self.early
        } else {
            t <= self.early
        }
    }

    fn after_interval(&self, t: i64) -> bool {
        if self.forward {
            t >= self.late
        } else {
            t > self.late
        }
    }

    fn raw_points(&self) -> &'a [DataValue] {
        self.series.points.get(self.from..self.to).unwrap_or(&[])
    }

    fn partial_bit(&self) -> u16 {
        if self.early < self.data_start || self.late > self.data_end || self.interval.truncated {
            HISTORIAN_PARTIAL
        } else {
            0
        }
    }

    /// A value computed for this interval, at its start time.
    fn calculated(&self, value: Option<Variant>, status: StatusCode) -> DataValue {
        result(
            self.interval.start,
            value,
            status,
            HISTORIAN_CALCULATED | self.partial_bit(),
        )
    }

    fn invalid(&self) -> DataValue {
        result(
            self.interval.start,
            None,
            StatusCode::BAD_AGGREGATE_INVALID_INPUTS,
            0,
        )
    }

    /// A result in the data type of the source; `BadAggregateInvalidInputs` when it does not fit.
    fn like_source(&self, n: Num, like: &Variant, status: StatusCode) -> DataValue {
        match n.into_variant_like(like) {
            Some(v) => self.calculated(Some(v), status),
            None => self.invalid(),
        }
    }

    // ----------------------------------------------------------------- value weighted

    /// Status from the number of good / bad values.
    fn value_status(&self) -> StatusCode {
        let (mut good, mut bad, mut total) = (0i64, 0i64, 0i64);
        for p in self.raw_points() {
            total += 1;
            let s = p.status();
            if s.is_good() {
                good += 1;
            } else if is_bad(s, self.o) {
                bad += 1;
            }
        }
        percent_status(good, bad, total, self.o)
    }

    /// Count and NumberOfTransitions.
    fn counted(&self, n: usize) -> DataValue {
        let status = self.value_status();
        if status.is_bad() {
            return result(self.interval.start, None, status, 0);
        }
        self.calculated(Some(Variant::Int32(i32::try_from(n).unwrap_or(i32::MAX))), status)
    }

    fn count(&self) -> DataValue {
        self.counted(self.raw_points().iter().filter(|p| p.status().is_good()).count())
    }

    fn transitions(&self) -> DataValue {
        let mut previous = self
            .series
            .good_before(self.from, self.o)
            .and_then(|(_, p)| p.value.as_ref());
        let mut n = 0;
        for p in self.raw_points() {
            if is_bad(p.status(), self.o) {
                continue;
            }
            let value = p.value.as_ref();
            if previous.is_none() || previous != value {
                n += 1;
            }
            previous = value;
        }
        self.counted(n)
    }

    /// Good raw values as `f64`, and whether some values were not good. `None`: a good value is
    /// not numeric.
    fn moments(&self) -> Option<(u32, f64, f64, bool)> {
        // Welford: numerically stable in one pass
        let (mut n, mut mean, mut m2, mut skipped) = (0u32, 0.0, 0.0, false);
        for p in self.raw_points() {
            if !p.status().is_good() {
                skipped = true;
                continue;
            }
            let x = Num::of(p.value.as_ref()?)?.as_f64();
            n = n.saturating_add(1);
            let d = x - mean;
            mean += d / f64::from(n);
            m2 += d * (x - mean);
        }
        Some((n, mean, m2, skipped))
    }

    fn average(&self) -> DataValue {
        match self.moments() {
            None => self.invalid(),
            Some((0, ..)) => no_data(self.interval),
            Some((_, mean, ..)) => result(
                self.interval.start,
                Some(Variant::Double(mean)),
                self.value_status(),
                HISTORIAN_CALCULATED,
            ),
        }
    }

    fn deviation(&self, sample: bool, square_root: bool) -> DataValue {
        let (n, m2, skipped) = match self.moments() {
            None => return self.invalid(),
            Some((0, ..)) => return no_data(self.interval),
            Some((n, _, m2, skipped)) => (n, m2, skipped),
        };
        let variance = match n {
            1 => 0.0,
            n if sample => m2 / f64::from(n - 1),
            n => m2 / f64::from(n),
        };
        let v = if square_root { variance.sqrt() } else { variance };
        self.calculated(Some(Variant::Double(v)), sub_normal_if(skipped))
    }

    /// Minimum / Maximum over the good raw values.
    fn extreme(&self, order: Ordering) -> Extreme {
        let mut e = Extreme::default();
        let mut uncertain: Option<Num> = None;
        for p in self.raw_points() {
            let s = p.status();
            if s.is_good() {
                match &p.value {
                    Some(v) => e.consider(v, order, time_of(p), Location::Raw),
                    None => e.invalid = true,
                }
            } else if is_bad(s, self.o) {
                e.sub_normal = true;
            } else if let Some(n) = p.value.as_ref().and_then(Num::of)
                && uncertain.is_none_or(|u| n.cmp(u) == order)
            {
                uncertain = Some(n);
            }
        }
        // an uncertain value beyond the best good one
        if let (Some(u), Some((best, _))) = (uncertain, &e.value) {
            e.sub_normal |= u.cmp(*best) == order;
        }
        e
    }

    fn range(&self) -> DataValue {
        let (min, max) = (self.extreme(Ordering::Less), self.extreme(Ordering::Greater));
        if min.invalid {
            return self.invalid();
        }
        match (min.value, max.value) {
            (Some((a, like)), Some((b, _))) => {
                self.like_source(b.minus(a), &like, sub_normal_if(min.sub_normal || max.sub_normal))
            }
            _ => no_data(self.interval),
        }
    }

    fn delta(&self) -> DataValue {
        let points = self.raw_points();
        let good = |p: &&DataValue| p.status().is_good();
        let (Some(first), Some(last)) = (points.iter().find(good), points.iter().rev().find(good)) else {
            return no_data(self.interval);
        };
        // non-good values skipped while looking for the first or the last value
        let skipped = [points.first(), points.last()]
            .iter()
            .flatten()
            .any(|p| p.status().is_not_good());
        let (Some(a), Some(b)) = (first.value.as_ref(), last.value.as_ref()) else {
            return self.invalid();
        };
        match (Num::of(a), Num::of(b)) {
            (Some(x), Some(y)) => self.like_source(y.minus(x), a, sub_normal_if(skipped)),
            _ => self.invalid(),
        }
    }

    /// Start and End: the raw value with its own status.
    fn raw(&self, p: Option<&DataValue>) -> DataValue {
        let Some(p) = p else {
            return no_data(self.interval);
        };
        result(
            p.source_timestamp.unwrap_or(self.interval.start),
            p.value.clone(),
            p.status(),
            self.partial_bit(),
        )
    }

    fn worst_quality(&self, bounds: bool) -> DataValue {
        // TreatUncertainAsBad is ignored
        let o = AggregateOptions {
            treat_uncertain_as_bad: false,
            ..*self.o
        };
        let rank = |s: StatusCode| match () {
            () if s.is_bad() => 2,
            () if s.is_uncertain() => 1,
            () => 0,
        };
        let mut worst: Option<StatusCode> = None;
        let mut multiple = false;
        let mut add = |s: StatusCode| match worst {
            Some(w) if rank(s) == rank(w) => multiple = true,
            Some(w) if rank(s) < rank(w) => {}
            _ => {
                worst = Some(s.code());
                multiple = false;
            }
        };
        if bounds {
            add(self.series.simple_bound(self.early, &o).status);
        }
        for p in self.raw_points() {
            // points at the limits are the bounds
            if !(bounds && (time_of(p) == self.early || time_of(p) == self.late)) {
                add(p.status());
            }
        }
        if bounds {
            add(self.series.simple_bound(self.late, &o).status);
        }
        let Some(worst) = worst else {
            return no_data(self.interval);
        };
        let bits = if multiple && worst.is_not_good() {
            HISTORIAN_MULTI_VALUE
        } else {
            0
        };
        result(
            self.interval.start,
            Some(Variant::StatusCode(worst)),
            StatusCode::GOOD,
            HISTORIAN_CALCULATED | self.partial_bit() | bits,
        )
    }

    // ----------------------------------------------------------------- time weighted

    /// End of the interval, or 1 ms after the last point when the data stops before.
    fn effective_late(&self) -> i64 {
        if self.late > self.data_end {
            self.data_end.saturating_add(RESOLUTION).min(self.late)
        } else {
            self.late
        }
    }

    fn region<'v>(
        &self,
        a: (i64, StatusCode, Option<&'v Variant>),
        b: (i64, StatusCode, Option<&'v Variant>),
    ) -> Region<'v> {
        let sloped = !self.o.stepped && a.2.is_none_or(can_slope);
        Region {
            duration: b.0.saturating_sub(a.0),
            status: a.1,
            value: a.2,
            end_value: b.2.filter(|_| sloped && !is_bad(b.1, self.o)),
            uncertain_end: sloped && b.1.is_not_good(),
        }
    }

    /// Calls `f` for each region of the interval, delimited by the simple bounds and the raw
    /// points.
    fn regions(&self, mut f: impl FnMut(&Region<'_>)) {
        let end = self.effective_late();
        let start_bound = self.series.simple_bound(self.early, self.o);
        let end_bound = self.series.simple_bound(end, self.o);
        let mut current = (self.early, start_bound.status, start_bound.value.as_ref());
        for p in self.raw_points() {
            let t = time_of(p);
            if t <= self.early || t >= end {
                continue;
            }
            f(&self.region(current, (t, p.status(), p.value.as_ref())));
            // an uncertain point treated as bad starts a bad region
            let status = if is_bad(p.status(), self.o) {
                StatusCode::BAD
            } else {
                p.status()
            };
            current = (t, status, p.value.as_ref());
        }
        f(&self.region(current, (end, end_bound.status, end_bound.value.as_ref())));
    }

    fn time_status(&self) -> StatusCode {
        let mut s = TimeStatus::default();
        self.regions(|r| s.add(r, self.o));
        s.status(self.o)
    }

    /// TimeAverage2 / Total2.
    #[allow(clippy::cast_precision_loss)]
    fn time_average2(&self, total: bool) -> DataValue {
        let (mut area, mut duration, mut invalid) = (0.0, 0i64, false);
        let mut s = TimeStatus::default();
        self.regions(|r| {
            s.add(r, self.o);
            if r.status.is_bad() || r.duration <= 0 {
                return;
            }
            let Some(a) = r.value.and_then(Num::of) else {
                invalid = true;
                return;
            };
            let b = r.end_value.and_then(Num::of).unwrap_or(a);
            area += (a.as_f64() + b.as_f64()) / 2.0 * r.duration as f64;
            duration += r.duration;
        });
        if invalid {
            return self.invalid();
        }
        if duration == 0 {
            return no_data(self.interval);
        }
        let v = if total {
            area / DateTime::TICKS_PER_SECOND as f64
        } else {
            area / duration as f64
        };
        self.calculated(Some(Variant::Double(v)), s.status(self.o))
    }

    /// TimeAverage / Total: interpolated bounds, sloped lines between the non-bad points.
    #[allow(clippy::cast_precision_loss)]
    fn time_average(&self, total: bool) -> DataValue {
        // always sloped, whatever the Stepped property
        let o = AggregateOptions {
            stepped: false,
            ..*self.o
        };
        let mut sub_normal = false;
        let mut area = 0.0;
        let mut previous: Option<(i64, f64)> = None;
        let mut origin = self.early;
        let mut add = |t: i64, v: Option<&Variant>, sub_normal: &mut bool| -> bool {
            let Some(x) = v.and_then(Num::of).map(Num::as_f64) else {
                return false;
            };
            match previous {
                Some((t0, x0)) => area += (x0 + x) / 2.0 * t.saturating_sub(t0) as f64,
                None => {
                    // the data starts inside the interval
                    *sub_normal |= t > origin;
                    origin = t;
                }
            }
            previous = Some((t, x));
            true
        };
        let start = self.series.interpolated_bound(self.early, &o);
        let mut valid = true;
        if !start.status.is_bad() {
            sub_normal |= start.status.is_uncertain();
            valid &= add(self.early, start.value.as_ref(), &mut sub_normal);
        }
        for p in self.raw_points() {
            if is_bad(p.status(), &o) {
                sub_normal = true;
                continue;
            }
            sub_normal |= p.status().is_uncertain();
            if time_of(p) > self.early {
                valid &= add(time_of(p), p.value.as_ref(), &mut sub_normal);
            }
        }
        let end = self.series.interpolated_bound(self.late, &o);
        if !end.status.is_bad() {
            sub_normal |= end.status.is_uncertain();
            valid &= add(self.late, end.value.as_ref(), &mut sub_normal);
        }
        if !valid {
            return self.invalid();
        }
        let width = self.late.saturating_sub(origin);
        if previous.is_none() || width <= 0 {
            return no_data(self.interval);
        }
        let v = if total {
            area / DateTime::TICKS_PER_SECOND as f64
        } else {
            area / width as f64
        };
        self.calculated(Some(Variant::Double(v)), sub_normal_if(sub_normal))
    }

    fn extreme2(&self, order: Ordering) -> Extreme {
        let mut e = Extreme::default();
        let (start_time, end_time) = (self.interval.start.ticks(), self.interval.end.ticks());
        let start = self.series.simple_bound(start_time, self.o);
        let location = if start.raw {
            Location::Raw
        } else {
            Location::Interpolated
        };
        if let Some(v) = &start.value
            && !is_bad(start.status, self.o)
        {
            e.consider(v, order, start_time, location);
        }
        for p in self.raw_points() {
            if is_bad(p.status(), self.o) || time_of(p) == start_time {
                continue;
            }
            match &p.value {
                Some(v) => e.consider(v, order, time_of(p), Location::Raw),
                None => e.invalid = true,
            }
        }
        if !self.o.stepped {
            let end = self.series.simple_bound(end_time, self.o);
            if let Some(v) = end.value.as_ref().filter(|v| can_slope(v))
                && !is_bad(end.status, self.o)
            {
                let effective = if self.forward {
                    end_time.saturating_sub(RESOLUTION)
                } else {
                    end_time.saturating_add(RESOLUTION)
                };
                let location = if end.raw {
                    Location::RawEnd
                } else {
                    Location::InterpolatedEnd
                };
                e.consider(v, order, effective, location);
            }
        }
        e.status = Some(self.time_status());
        e
    }

    fn range2(&self) -> DataValue {
        let (min, max) = (self.extreme2(Ordering::Less), self.extreme2(Ordering::Greater));
        if min.invalid {
            return self.invalid();
        }
        let status = min.status.unwrap_or(StatusCode::GOOD);
        match (min.value, max.value) {
            (Some((a, like)), Some((b, _))) if !status.is_bad() => {
                self.like_source(b.minus(a), &like, status)
            }
            _ => no_data(self.interval),
        }
    }

    fn duration_in_state(&self, zero: bool) -> DataValue {
        let (mut d, mut invalid) = (0i64, false);
        let mut s = TimeStatus::default();
        self.regions(|r| {
            s.add(r, self.o);
            if !r.status.is_good() {
                return;
            }
            match r.value.and_then(Num::of) {
                Some(n) if n.is_zero() == zero => d += r.duration,
                Some(_) => {}
                None => invalid = true,
            }
        });
        if invalid {
            return self.invalid();
        }
        self.calculated(Some(Variant::Double(millis(d))), s.status(self.o))
    }

    fn duration_quality(&self, good: bool, percent: bool) -> DataValue {
        let (mut d, mut total) = (0i64, 0i64);
        self.regions(|r| {
            total += r.duration;
            if if good {
                r.status.is_good()
            } else {
                r.status.is_bad()
            } {
                d += r.duration;
            }
        });
        let v = if percent {
            if total > 0 {
                millis(d) * 100.0 / millis(total)
            } else {
                0.0
            }
        } else {
            millis(d)
        };
        self.calculated(Some(Variant::Double(v)), StatusCode::GOOD)
    }

    fn delta_bounds(&self) -> DataValue {
        let a = self.series.simple_bound(self.interval.start.ticks(), self.o);
        let b = self.series.simple_bound(self.interval.end.ticks(), self.o);
        if a.status.is_bad() || b.status.is_bad() {
            return result(
                self.interval.start,
                None,
                StatusCode::BAD_NO_DATA,
                self.partial_bit(),
            );
        }
        let (Some(x), Some(y)) = (&a.value, &b.value) else {
            return self.invalid();
        };
        match (Num::of(x), Num::of(y)) {
            (Some(p), Some(q)) => self.like_source(
                q.minus(p),
                x,
                sub_normal_if(a.status.is_uncertain() || b.status.is_uncertain()),
            ),
            _ => self.invalid(),
        }
    }
}

fn sub_normal_if(b: bool) -> StatusCode {
    if b {
        StatusCode::UNCERTAIN_DATA_SUB_NORMAL
    } else {
        StatusCode::GOOD
    }
}
