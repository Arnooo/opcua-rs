//! Every example of OPC 10000-13 Annex A (`AggregateExamples.csv` 1.05 of the OPC Foundation
//! UA-Nodeset repository, MIT licence): 37 aggregates over 5 historians.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;

use opcua_rs_history::aggregate::{
    AggregateOptions, AggregateType, HISTORIAN_CALCULATED, HISTORIAN_INTERPOLATED, HISTORIAN_MULTI_VALUE,
    HISTORIAN_PARTIAL, IntervalGrid, Series, compute, compute_annotation_count,
};
use opcua_rs_types::{DataValue, DateTime, StatusCode, Variant};

const CSV: &str = include_str!("data/AggregateExamples.csv");

fn time(s: &str) -> DateTime {
    format!("2012-01-02T{s}Z").parse().unwrap()
}

/// Splits a CSV line (quotes, no escaped quotes in this file).
fn split(line: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut quoted = false;
    for c in line.chars() {
        match c {
            '"' => quoted = !quoted,
            ',' if !quoted => out.push(String::new()),
            c => out.last_mut().unwrap().push(c),
        }
    }
    out.iter().map(|s| s.trim().to_owned()).collect()
}

fn severity(s: &str) -> StatusCode {
    match s {
        "Good" => StatusCode::GOOD,
        "Bad" => StatusCode::BAD,
        "Uncertain" => StatusCode::UNCERTAIN,
        "UncertainDataSubNormal" => StatusCode::UNCERTAIN_DATA_SUB_NORMAL,
        "BadNoData" | "Bad_NoData" => StatusCode::BAD_NO_DATA,
        other => panic!("status {other}"),
    }
}

#[derive(Debug, Default, Clone)]
struct Table {
    historian: String,
    aggregate: String,
    interval: f64,
    options: AggregateOptions,
    rows: Vec<Vec<String>>,
}

/// (raw data, processed data)
fn parse() -> (BTreeMap<String, Vec<DataValue>>, Vec<Table>) {
    let mut tables: Vec<Table> = Vec::new();
    let mut raw = BTreeMap::new();
    let mut aggregate = String::new();
    for line in CSV.lines() {
        let f = split(line);
        let key = f[0].as_str();
        if key.starts_with("End of Raw") {
            for t in tables.drain(..) {
                let points = t
                    .rows
                    .iter()
                    .map(|r| {
                        let value = match r[1].as_str() {
                            "" | "undefined" => None,
                            "true" => Some(Variant::Boolean(true)),
                            "false" => Some(Variant::Boolean(false)),
                            v => Some(Variant::Double(v.parse().unwrap())),
                        };
                        DataValue {
                            value,
                            status: Some(severity(&r[2])),
                            source_timestamp: Some(time(&r[0])),
                            ..Default::default()
                        }
                    })
                    .collect::<Vec<_>>();
                raw.insert(t.historian, points);
            }
        } else if key.starts_with("Historian") {
            tables.push(Table {
                historian: key.to_owned(),
                aggregate: aggregate.clone(),
                ..Default::default()
            });
        } else if key == "Aggregate" {
            aggregate = f[1].clone();
        } else if let Some(t) = tables.last_mut() {
            let o = &mut t.options;
            match key {
                "Stepped" => o.stepped = f[1] == "true",
                "Treat Uncertain as Bad" => o.treat_uncertain_as_bad = f[1] == "true",
                "Percent Bad" => o.percent_data_bad = f[1].parse().unwrap(),
                "Percent Good" => o.percent_data_good = f[1].parse().unwrap(),
                "Use Sloped Extrapolation" => o.use_sloped_extrapolation = f[1] == "true",
                "Processing Interval" => t.interval = f[1].parse().unwrap(),
                k if k.starts_with("12:") => t.rows.push(f),
                _ => {}
            }
        }
    }
    (raw, tables)
}

fn show(dv: &DataValue) -> String {
    let ms = dv
        .source_timestamp
        .unwrap()
        .to_unix_millis()
        .rem_euclid(43_200_000);
    let (m, s, ms) = (ms / 60_000 % 60, ms / 1000 % 60, ms % 1000);
    let value = match &dv.value {
        None => String::new(),
        Some(Variant::StatusCode(s)) => s.name().unwrap().to_owned(),
        Some(v) => format!("{v}"),
    };
    let s0 = dv.status();
    let mut status = s0.name().unwrap().to_owned();
    for (bit, name) in [
        (HISTORIAN_CALCULATED, "Calculated"),
        (HISTORIAN_INTERPOLATED, "Interpolated"),
        (HISTORIAN_MULTI_VALUE, "MultipleValues"),
        (HISTORIAN_PARTIAL, "Partial"),
    ] {
        if s0.info_bits() & bit != 0 {
            status += ", ";
            status += name;
        }
    }
    format!("12:{m:02}:{s:02}.{ms:03} | {value} | {status}")
}

/// Rows of the examples contradicting the normative text or the other tables, with the reason
/// (see docs/API-history.md): `(historian, aggregate, row, reason)`; row `*` = whole table.
const DEVIATIONS: &[(&str, &str, &str, &str)] = &[
    // §5.4.3.8: "this calculation always uses a SlopedInterpolation"; the TimeAverage table of the
    // same historian is sloped.
    ("Historian3", "Total", "*", "stepped values"),
    // §5.4.3.2: 60 % bad >= PercentDataBad = 50 is Bad, the table has Uncertain.
    ("Historian3", "TimeAverage2", "*", "60 % bad"),
    ("Historian3", "Total2", "*", "60 % bad"),
    // §5.4.3.11: "If an Uncertain value is greater than the maximum Good value the Status is
    // Uncertain_DataSubNormal".
    ("Historian5", "Maximum", "12:01:04.000", "uncertain 70 > 30"),
    (
        "Historian5",
        "MaximumActualTime",
        "12:01:12.000",
        "uncertain 70 > 30",
    ),
    ("Historian5", "Range", "12:01:04.000", "uncertain 70 > 30"),
    // the start bound is uncertain, hence bad: 3 s, as in the Historian2 table
    ("Historian3", "DurationBad", "12:01:20.000", "start bound ignored"),
    ("Historian4", "DurationBad", "12:01:20.000", "start bound ignored"),
    ("Historian3", "PercentBad", "12:01:20.000", "start bound ignored"),
    ("Historian4", "PercentBad", "12:01:20.000", "start bound ignored"),
    // §5.4.3.36: "The server shall ignore the TreatUncertainAsBad", as in the tables of
    // Historian3 to 5
    (
        "Historian2",
        "WorstQuality2",
        "12:01:04.000",
        "uncertain bound as bad",
    ),
    (
        "Historian2",
        "WorstQuality2",
        "12:01:20.000",
        "uncertain bound as bad",
    ),
];

#[test]
fn annex_a_examples() {
    let (raw, tables) = parse();
    assert_eq!(raw.len(), 5);
    assert_eq!(tables.len(), 159);
    let mut failures = Vec::new();
    let mut checked = 0;
    let mut deviations = 0;
    let mut used = std::collections::BTreeSet::new();
    for t in &tables {
        let aggregate = *AggregateType::ALL
            .iter()
            .find(|a| a.name() == t.aggregate)
            .unwrap_or_else(|| panic!("aggregate {}", t.aggregate));
        let points = &raw[&t.historian];
        let series = Series::new(points);
        let (start, end) = (time("12:00:00"), time("12:01:40"));
        let results = if aggregate == AggregateType::AnnotationCount {
            // the examples count one annotation per raw value (not the annotations of the
            // raw data table)
            let annotations: Vec<DateTime> =
                points[1..].iter().map(|p| p.source_timestamp.unwrap()).collect();
            IntervalGrid::new(start, end, t.interval)
                .unwrap()
                .iter()
                .map(|i| compute_annotation_count(&series, &annotations, &i, &t.options))
                .collect()
        } else {
            compute(aggregate, &series, start, end, t.interval, &t.options).unwrap()
        };
        assert_eq!(results.len(), t.rows.len(), "{} {}", t.historian, t.aggregate);
        for (r, row) in results.iter().zip(&t.rows) {
            let mut parts = row[2].split(", ");
            let expected = severity(parts.next().unwrap());
            let mut bits = 0;
            for p in parts {
                bits |= match p {
                    "Calculated" => HISTORIAN_CALCULATED,
                    "Interpolated" => HISTORIAN_INTERPOLATED,
                    "Partial" => HISTORIAN_PARTIAL,
                    "MultipleValues" | "Multiple Values" => HISTORIAN_MULTI_VALUE,
                    other => panic!("bit {other}"),
                };
            }
            let s = r.status();
            let value_ok = match (&r.value, row[1].as_str()) {
                (None, "") => true,
                (Some(Variant::StatusCode(s)), v) => *s == severity(v),
                (Some(v), e) if !e.is_empty() => {
                    let v = match v {
                        Variant::Double(d) => *d,
                        Variant::Int32(i) => f64::from(*i),
                        _ => panic!("{v:?}"),
                    };
                    (v - e.parse::<f64>().unwrap()).abs() < 1.1e-3
                }
                _ => false,
            };
            // Raw values keep their own timestamp in the *ActualTime, Start and End aggregates
            let ok = value_ok
                && s.code() == expected
                && s.info_bits() & 0x1F == bits
                && r.source_timestamp == Some(time(&row[0]));
            let deviation = DEVIATIONS
                .iter()
                .position(|d| d.0 == t.historian && d.1 == t.aggregate && (d.2 == "*" || d.2 == row[0]));
            match (ok, deviation) {
                (true, _) => checked += 1,
                (false, Some(i)) => {
                    used.insert(i);
                    deviations += 1;
                }
                (false, None) => failures.push(format!(
                    "{} {}: {} instead of {} | {} | {}",
                    t.historian,
                    t.aggregate,
                    show(r),
                    row[0],
                    row[1],
                    row[2]
                )),
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} failures\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert_eq!(used.len(), DEVIATIONS.len(), "obsolete deviations");
    println!("{checked} rows identical, {deviations} documented deviations");
    assert_eq!((checked, deviations), (1358, 35));
}
