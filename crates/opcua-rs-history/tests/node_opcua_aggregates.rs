//! The expectations of node-opcua's own aggregate tests (`data/node_opcua_aggregates.csv`,
//! extracted from packages/node-opcua-aggregates/test, MIT licence), over the historians of
//! its test_helpers/create_historizing_variables.ts.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use opcua_rs_history::aggregate::{
    AggregateOptions, AggregateType, HISTORIAN_CALCULATED, HISTORIAN_INTERPOLATED, HISTORIAN_PARTIAL, Series,
    compute, value_at,
};
use opcua_rs_types::{DataValue, DateTime, StatusCode, Variant};

fn time(s: &str) -> DateTime {
    format!("2012-01-02T{s}Z").parse().unwrap()
}

fn point(t: &str, value: Option<Variant>, status: StatusCode) -> DataValue {
    DataValue {
        value,
        status: Some(status),
        source_timestamp: Some(time(t)),
        ..Default::default()
    }
}

/// `createHistorian1` .. `createHistorian4`.
fn historian(n: &str) -> (Vec<DataValue>, AggregateOptions) {
    const NO_DATA: StatusCode = StatusCode::BAD_NO_DATA;
    const GOOD: StatusCode = StatusCode::GOOD;
    let lost = StatusCode::from_name("BadDataLost").unwrap();
    let last_usable = StatusCode::from_name("UncertainLastUsableValue").unwrap();
    let options = AggregateOptions::default();
    if n == "1" {
        let points = [
            ("12:00:00", None, NO_DATA),
            ("12:00:10", Some(10.0f32), GOOD),
            ("12:00:20", Some(20.0), GOOD),
            ("12:00:30", Some(30.0), GOOD),
            ("12:00:40", Some(40.0), StatusCode::BAD),
            ("12:00:50", Some(50.0), GOOD),
            ("12:01:00", Some(60.0), GOOD),
            ("12:01:10", Some(70.0), StatusCode::UNCERTAIN),
            ("12:01:20", Some(80.0), GOOD),
            ("12:01:30", Some(90.0), GOOD),
        ];
        return (
            points
                .into_iter()
                .map(|(t, v, s)| point(t, v.map(Variant::Float), s))
                .collect(),
            AggregateOptions {
                treat_uncertain_as_bad: false,
                ..options
            },
        );
    }
    let times = [
        ("12:00:00", 10.0, true, NO_DATA),
        ("12:00:02", 10.0, true, GOOD),
        ("12:00:25", 20.0, false, GOOD),
        ("12:00:28", 25.0, true, GOOD),
        ("12:00:39", 30.0, true, GOOD),
        ("12:00:42", 0.0, true, lost),
        ("12:00:48", 40.0, true, GOOD),
        ("12:00:52", 50.0, false, GOOD),
        ("12:01:12", 60.0, true, GOOD),
        ("12:01:17", 70.0, true, last_usable),
        ("12:01:23", 70.0, true, GOOD),
        ("12:01:26", 80.0, false, GOOD),
        ("12:01:30", 90.0, true, GOOD),
    ];
    let points = times
        .into_iter()
        .map(|(t, v, b, s)| {
            let v = if n == "4" {
                Variant::Boolean(b)
            } else {
                Variant::Double(v)
            };
            point(t, Some(v), s)
        })
        .collect();
    let options = match n {
        "2" => options,
        "3" => AggregateOptions {
            stepped: true,
            percent_data_bad: 50,
            percent_data_good: 50,
            ..options
        },
        _ => AggregateOptions {
            stepped: true,
            ..options
        },
    };
    (points, options)
}

/// Rows where node-opcua differs from Part 13 (and from its Annex A), with the Part 13 result:
/// `(aggregate, historian, time, reason)`.
const DEVIATIONS: &[(&str, &str, &str, &str)] = &[
    // node-opcua: Raw as soon as the *first* value is at the start time, even when the maximum
    // is another one
    ("Maximum", "1", "12:01:20.000", "missing Calculated"),
    ("Maximum", "2", "12:00:48.000", "missing Calculated"),
    ("Maximum", "3", "12:00:48.000", "missing Calculated"),
    // Annex A: 1 bad value out of 2 and PercentDataBad = PercentDataGood = 50 is Good
    ("Count", "3", "12:00:32.000", "time weighted percentage"),
    // Annex A: PercentGood is 0, Good
    ("PercentGood", "1", "12:00:32.000", "Bad instead of 0 %"),
];

#[test]
fn node_opcua_expectations() {
    let mut failures = Vec::new();
    let mut identical = 0;
    let mut deviations = Vec::new();
    for line in include_str!("data/node_opcua_aggregates.csv")
        .lines()
        .filter(|l| !l.starts_with('#'))
    {
        let f: Vec<&str> = line.split(';').collect();
        let aggregate = *AggregateType::ALL.iter().find(|a| a.name() == f[0]).unwrap();
        let (points, options) = historian(f[1]);
        let results = compute(
            aggregate,
            &Series::new(&points),
            time("12:00:00"),
            time("12:01:40"),
            f[2].parse().unwrap(),
            &options,
        )
        .unwrap();
        let r = results
            .iter()
            .find(|r| r.source_timestamp == Some(time(f[3])))
            .unwrap();
        let mut status = f[5].split(['#', '|']);
        let code = StatusCode::from_name(status.next().unwrap()).unwrap();
        let bits: u16 = status
            .map(|b| match b {
                "HistorianCalculated" => HISTORIAN_CALCULATED,
                "HistorianInterpolated" => HISTORIAN_INTERPOLATED,
                "HistorianPartial" => HISTORIAN_PARTIAL,
                other => panic!("{other}"),
            })
            .sum();
        let value = match &r.value {
            None => String::new(),
            Some(Variant::Boolean(b)) => b.to_string(),
            Some(v) => {
                let x = match v {
                    Variant::Double(x) => *x,
                    Variant::Float(x) => f64::from(*x),
                    Variant::Int32(x) => f64::from(*x),
                    other => panic!("{other:?}"),
                };
                if f[4].parse::<f64>().is_ok_and(|e| (e - x).abs() < 6e-4) {
                    f[4].to_owned()
                } else {
                    x.to_string()
                }
            }
        };
        let ok = value == f[4] && r.status().code() == code && r.status().info_bits() & 0x1F == bits;
        let expected_deviation = DEVIATIONS
            .iter()
            .position(|d| d.0 == f[0] && d.1 == f[1] && d.2 == f[3]);
        match (ok, expected_deviation) {
            (true, None) => identical += 1,
            (false, Some(i)) => deviations.push(i),
            _ => failures.push(format!("{line}: {value} {:?}", r.status())),
        }
    }
    assert!(failures.is_empty(), "{}\n{}", failures.len(), failures.join("\n"));
    assert_eq!(deviations.len(), DEVIATIONS.len());
    println!("{identical} rows identical, {} deviations", deviations.len());
}

/// packages/node-opcua-aggregates/test/test_aggregates_functions.ts, "Aggregates Intervals &
/// Regions".
#[test]
fn node_opcua_interpolation() {
    let substitute = StatusCode::from_name("UncertainSubstituteValue").unwrap();
    let points = [
        ("12:00:05", Some(10.0), StatusCode::GOOD),
        ("12:00:15", Some(20.0), StatusCode::GOOD),
        ("12:00:25", Some(30.0), StatusCode::GOOD),
        ("12:00:35", Some(31.0), substitute),
        ("12:00:45", Some(50.0), StatusCode::GOOD),
        ("12:00:55", None, StatusCode::BAD),
        ("12:01:05", Some(70.0), StatusCode::GOOD),
    ]
    .map(|(t, v, s)| point(t, v.map(Variant::Double), s));
    let series = Series::new(&points);
    let sub_normal = StatusCode::UNCERTAIN_DATA_SUB_NORMAL;
    let good = StatusCode::GOOD;
    // (time, sloped, stepped)
    let cases = [
        (
            "11:10:00",
            (None, StatusCode::BAD_NO_DATA),
            (None, StatusCode::BAD_NO_DATA),
        ),
        ("12:00:05", (Some(10.0), good), (Some(10.0), good)),
        ("12:00:10", (Some(15.0), good), (Some(10.0), good)),
        ("12:00:06", (Some(11.0), good), (Some(10.0), good)),
        ("12:00:35", (Some(31.0), substitute), (Some(31.0), substitute)),
        ("12:00:34", (Some(30.9), sub_normal), (Some(30.0), good)),
        // stepped: node-opcua returns Good although a Bad value is skipped at this very time;
        // §3.1.8: Uncertain
        ("12:00:55", (Some(60.0), sub_normal), (Some(50.0), sub_normal)),
        ("12:00:54", (Some(59.0), sub_normal), (Some(50.0), good)),
        ("12:01:10", (Some(70.0), sub_normal), (Some(70.0), sub_normal)),
    ];
    for (t, sloped, stepped) in cases {
        for (is_stepped, (value, status)) in [(false, sloped), (true, stepped)] {
            let o = AggregateOptions {
                treat_uncertain_as_bad: false,
                stepped: is_stepped,
                ..Default::default()
            };
            let at = time(t);
            let r = compute(
                AggregateType::Interpolative,
                &series,
                at,
                DateTime::from_ticks(at.ticks() + 100_000_000),
                0.0,
                &o,
            )
            .unwrap()
            .remove(0);
            assert_eq!(r.status().code(), status, "{t} {is_stepped}");
            match (&r.value, value) {
                (None, None) => {}
                (Some(Variant::Double(v)), Some(e)) => assert!((v - e).abs() < 1e-9, "{t}: {v}"),
                (v, _) => panic!("{t}: {v:?}"),
            }
            if t != "12:00:55" {
                let v = value_at(&series, at, false, &o);
                assert_eq!((v.status(), v.value), (r.status(), r.value), "{t}");
            }
        }
    }
    // a bad raw value at the requested time is returned as is by ReadAtTime
    let r = value_at(&series, time("12:00:55"), false, &AggregateOptions::default());
    assert_eq!((r.value, r.status), (None, Some(StatusCode::BAD)));
    // sloped extrapolation
    let o = AggregateOptions {
        treat_uncertain_as_bad: false,
        use_sloped_extrapolation: true,
        ..Default::default()
    };
    let r = value_at(&series, time("12:01:10"), false, &o);
    assert_eq!(r.value, Some(Variant::Double(75.0)));
    assert_eq!(r.status().code(), sub_normal);
}
