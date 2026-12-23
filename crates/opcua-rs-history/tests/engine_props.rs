//! Properties of the aggregate engine over random series.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use opcua_rs_history::aggregate::{
    AggregateOptions, AggregateType, IntervalGrid, Series, compute, compute_annotation_count,
    compute_interval, value_at,
};
use opcua_rs_types::{DataValue, DateTime, StatusCode, Variant};
use proptest::prelude::*;

fn t(ms: i64) -> DateTime {
    DateTime::from_unix_millis(1_000_000 + ms)
}

fn status() -> impl Strategy<Value = StatusCode> {
    prop_oneof![
        6 => Just(StatusCode::GOOD),
        1 => Just(StatusCode::UNCERTAIN),
        1 => Just(StatusCode::BAD),
        1 => Just(StatusCode::BAD_NO_DATA),
    ]
}

fn number() -> impl Strategy<Value = Option<Variant>> {
    (-1000.0..1000.0f64).prop_map(|v| Some(Variant::Double(v)))
}

fn any_value() -> impl Strategy<Value = Option<Variant>> {
    prop_oneof![
        any::<f64>().prop_map(|v| Some(Variant::Double(v))),
        any::<i64>().prop_map(|v| Some(Variant::Int64(v))),
        any::<u64>().prop_map(|v| Some(Variant::UInt64(v))),
        any::<bool>().prop_map(|v| Some(Variant::Boolean(v))),
        any::<u8>().prop_map(|v| Some(Variant::Byte(v))),
        Just(Some(Variant::from("text"))),
        Just(None),
        Just(Some(Variant::Empty)),
    ]
}

fn series(value: impl Strategy<Value = Option<Variant>>) -> impl Strategy<Value = Vec<DataValue>> {
    prop::collection::btree_map(0i64..200, (value, status()), 0..40).prop_map(|m| {
        m.into_iter()
            .map(|(ms, (value, s))| DataValue {
                value,
                status: Some(s),
                source_timestamp: Some(t(ms)),
                ..Default::default()
            })
            .collect()
    })
}

fn options() -> impl Strategy<Value = AggregateOptions> {
    (any::<bool>(), 0u8..=100, 0u8..=100, any::<bool>(), any::<bool>()).prop_map(
        |(treat_uncertain_as_bad, good, bad, use_sloped_extrapolation, stepped)| AggregateOptions {
            treat_uncertain_as_bad,
            percent_data_good: good.max(100 - bad),
            percent_data_bad: bad,
            use_sloped_extrapolation,
            stepped,
        },
    )
}

fn f(v: &DataValue) -> Option<f64> {
    match v.value {
        Some(Variant::Double(d)) => Some(d),
        Some(Variant::Int32(i)) => Some(f64::from(i)),
        _ => None,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(400))]

    /// Any data: no panic, one result per interval, no value with a bad status.
    #[test]
    fn total(points in series(any_value()), o in options(), a in -50i64..250, b in -50i64..250, step in 0u32..90) {
        prop_assume!(a != b);
        let s = Series::new(&points);
        for aggregate in AggregateType::ALL {
            let r = compute(*aggregate, &s, t(a), t(b), f64::from(step), &o).unwrap();
            let n = IntervalGrid::new(t(a), t(b), f64::from(step)).unwrap().count();
            prop_assert_eq!(u64::try_from(r.len()).unwrap(), n);
            for v in &r {
                prop_assert!(v.source_timestamp.is_some());
                prop_assert!(!(v.status().is_bad() && v.value.is_some()));
            }
        }
        value_at(&s, t(a), true, &o);
        value_at(&s, t(a), false, &o);
    }

    #[test]
    fn invariants(points in series(number()), o in options(), a in 0i64..200, len in 1i64..200) {
        use AggregateType as A;
        let s = Series::new(&points);
        let (start, end) = (t(a), t(a + len));
        let get = |aggregate| compute(aggregate, &s, start, end, 0.0, &o).unwrap().remove(0);
        // naive minimum, maximum, count, average over the good raw values
        let good: Vec<f64> = points
            .iter()
            .filter(|p| p.source_timestamp >= Some(start) && p.source_timestamp < Some(end))
            .filter(|p| p.status().is_good())
            .filter_map(f)
            .collect();
        if good.is_empty() {
            prop_assert_eq!(get(A::Minimum).status().code(), StatusCode::BAD_NO_DATA);
        } else {
            let (min, max) = (get(A::Minimum), get(A::Maximum));
            prop_assert_eq!(f(&min), good.iter().copied().reduce(f64::min));
            prop_assert_eq!(f(&max), good.iter().copied().reduce(f64::max));
            prop_assert!((f(&get(A::Range)).unwrap() - (f(&max).unwrap() - f(&min).unwrap())).abs() < 1e-9);
            if let Some(avg) = f(&get(A::Average)) {
                let naive = good.iter().sum::<f64>() / good.len() as f64;
                prop_assert!((avg - naive).abs() < 1e-6);
            }
            let sd = f(&get(A::StandardDeviationPopulation)).unwrap();
            let variance = f(&get(A::VariancePopulation)).unwrap();
            prop_assert!((sd * sd - variance).abs() < 1e-6 * variance.max(1.0));
        }
        if let Some(n) = f(&get(A::Count)) {
            prop_assert_eq!(n, good.len() as f64);
        }
        if let (Some(g), Some(b)) = (f(&get(A::DurationGood)), f(&get(A::DurationBad))) {
            prop_assert!(g >= 0.0 && b >= 0.0 && g + b <= len as f64 + 1e-9);
            let zero = f(&get(A::DurationInStateZero)).unwrap_or(0.0);
            let non_zero = f(&get(A::DurationInStateNonZero)).unwrap_or(0.0);
            prop_assert!(zero + non_zero <= g + 1e-9);
        }
        if let (Some(g), Some(b)) = (f(&get(A::PercentGood)), f(&get(A::PercentBad))) {
            prop_assert!((0.0..=100.0).contains(&g) && (0.0..=100.0).contains(&b) && g + b <= 100.0 + 1e-9);
        }
        // time averages stay between the extremes of the data
        if !o.use_sloped_extrapolation {
            let all: Vec<f64> = points.iter().filter_map(f).collect();
            let min = all.iter().copied().fold(f64::MAX, f64::min);
            let max = all.iter().copied().fold(f64::MIN, f64::max);
            for x in [get(A::TimeAverage), get(A::TimeAverage2)].iter().filter_map(f) {
                prop_assert!(x >= min - 1e-6 && x <= max + 1e-6, "{} not in {}..{}", x, min, max);
            }
        }
    }

    /// The context documented on `Series` is enough: same results from a window of the archive.
    #[test]
    fn window(points in series(number()), o in options(), a in 0i64..200, b in 0i64..200) {
        prop_assume!(a != b);
        let whole = Series::new(&points);
        let data = |p: &&DataValue| p.status().code() != StatusCode::BAD_NO_DATA;
        let (Some(first), Some(last)) = (points.iter().find(data), points.iter().rev().find(data)) else {
            return Ok(());
        };
        let (early, late) = (t(a.min(b)), t(a.max(b)));
        let usable = |p: &DataValue| {
            p.status().is_good() || (!o.treat_uncertain_as_bad && p.status().is_uncertain())
        };
        let i = points.partition_point(|p| p.source_timestamp < Some(early));
        let from = points[..i]
            .iter()
            .enumerate()
            .rev()
            .filter(|(_, p)| usable(p))
            .nth(1)
            .map_or(0, |(i, _)| i);
        let j = points.partition_point(|p| p.source_timestamp <= Some(late));
        let to = points[j..].iter().position(usable).map_or(points.len(), |k| j + k + 1);
        let window = Series::with_extent(
            &points[from..to],
            first.source_timestamp.unwrap(),
            last.source_timestamp.unwrap(),
        );
        for g in IntervalGrid::new(t(a), t(b), 0.0).unwrap().iter() {
            for aggregate in AggregateType::ALL {
                prop_assert_eq!(
                    compute_interval(*aggregate, &whole, &g, &o),
                    compute_interval(*aggregate, &window, &g, &o),
                    "{:?}", aggregate
                );
            }
        }
    }
}

/// Time running backwards: the later time is included, the earlier one excluded; the values are
/// those of the forward intervals shifted by one interval (§5.4.2.2) when no value lies on a
/// limit.
#[test]
fn backwards() {
    use AggregateType as A;
    let points: Vec<DataValue> = (0..20)
        .map(|i| DataValue::new(f64::from(i)).with_source_timestamp(t(i64::from(i) * 10 + 5)))
        .collect();
    let s = Series::new(&points);
    let o = AggregateOptions::default();
    for a in AggregateType::ALL {
        if matches!(
            a,
            A::Interpolative | A::StartBound | A::EndBound | A::DeltaBounds | A::AnnotationCount
        ) {
            continue;
        }
        let forward = compute(*a, &s, t(0), t(150), 50.0, &o).unwrap();
        let backward = compute(*a, &s, t(150), t(0), 50.0, &o).unwrap();
        for (x, y) in forward.iter().zip(backward.iter().rev()) {
            // the bound holding the extreme is at the other end: other location bits
            if !a.name().ends_with('2') {
                assert_eq!(x.status(), y.status(), "{a:?}");
            }
            assert_eq!(x.value, y.value, "{a:?}");
        }
    }
    // limits: 5 is in [5, 15) and not in (5, 15]
    let one = |a, start, end| compute(a, &s, t(start), t(end), 0.0, &o).unwrap().remove(0).value;
    assert_eq!(one(A::End, 5, 15), Some(Variant::Double(0.0)));
    assert_eq!(one(A::End, 15, 5), Some(Variant::Double(1.0)));
    assert_eq!(one(A::DeltaBounds, 15, 35), Some(Variant::Double(2.0)));
    assert_eq!(one(A::DeltaBounds, 35, 15), Some(Variant::Double(-2.0)));
}

#[test]
fn integer_types() {
    let points: Vec<DataValue> = [u64::MAX, 3, u64::MAX - 1]
        .iter()
        .zip(0..)
        .map(|(v, i)| DataValue::new(*v).with_source_timestamp(t(i)))
        .collect();
    let s = Series::new(&points);
    let o = AggregateOptions::default();
    let get = |a| compute(a, &s, t(0), t(3), 0.0, &o).unwrap().remove(0);
    // no precision loss through f64
    assert_eq!(get(AggregateType::Maximum).value, Some(Variant::UInt64(u64::MAX)));
    assert_eq!(
        get(AggregateType::Range).value,
        Some(Variant::UInt64(u64::MAX - 3))
    );
    // -1 is not representable in the source type
    assert_eq!(
        get(AggregateType::Delta).status(),
        StatusCode::BAD_AGGREGATE_INVALID_INPUTS
    );
    let annotations = [t(0), t(1), t(1), t(3)];
    let i = IntervalGrid::new(t(0), t(3), 0.0).unwrap().get(0).unwrap();
    assert_eq!(
        compute_annotation_count(&s, &annotations, &i, &o).value,
        Some(Variant::Int32(3))
    );
}
