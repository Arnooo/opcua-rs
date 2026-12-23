//! Storage back ends: the same scenarios (and random operations) against each of them.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use opcua_rs_history::aggregate::HISTORIAN_EXTRA_DATA;
use opcua_rs_history::{
    HistoryStorage, MemoryHistory, MemoryHistoryOptions, ModificationContext, ModifiedQuery, RawQuery,
    UpdateMode,
};
use opcua_rs_types::{DataValue, DateTime, HistoryUpdateType, NodeId, StatusCode, Variant};

fn t(ms: i64) -> DateTime {
    DateTime::from_unix_millis(ms)
}

fn dv(ms: i64, v: impl Into<Variant>) -> DataValue {
    DataValue::new(v).with_source_timestamp(t(ms))
}

fn node(i: u32) -> NodeId {
    NodeId::numeric(1, i)
}

fn values(p: &[DataValue]) -> Vec<f64> {
    p.iter()
        .map(|v| match v.value {
            Some(Variant::Double(d)) => d,
            ref other => panic!("{other:?}"),
        })
        .collect()
}

fn ctx(user: &str) -> ModificationContext {
    ModificationContext::now(user)
}

fn all(limit: usize) -> RawQuery {
    RawQuery::new(DateTime::MIN, DateTime::MAX, limit)
}

fn modified(limit: usize, descending: bool) -> ModifiedQuery {
    ModifiedQuery {
        range: RawQuery {
            descending,
            ..all(limit)
        },
        after: None,
    }
}

fn scenario(s: &dyn HistoryStorage) {
    let n = node(1);
    assert!(s.read_raw(&n, &all(10)).unwrap().values.is_empty());
    // out of order, several nodes, missing timestamps
    s.append(&[
        (n.clone(), dv(30, 3.0)),
        (n.clone(), dv(10, 1.0)),
        (node(2), dv(10, 100.0)),
        (n.clone(), dv(20, 2.0).with_status(StatusCode::UNCERTAIN)),
        (node(3), DataValue::new(7.0)),
    ])
    .unwrap();
    let p = s.read_raw(&n, &all(10)).unwrap();
    assert_eq!((values(&p.values), p.more), (vec![1.0, 2.0, 3.0], false));
    assert_eq!(p.values[1].status(), StatusCode::UNCERTAIN);
    let stamped = s.read_raw(&node(3), &all(10)).unwrap();
    assert!(stamped.values[0].source_timestamp.is_some());
    let p = s.read_raw(&n, &all(2)).unwrap();
    assert_eq!((values(&p.values), p.more), (vec![1.0, 2.0], true));
    let p = s.read_raw(&n, &all(2).descending()).unwrap();
    assert_eq!((values(&p.values), p.more), (vec![3.0, 2.0], true));
    // both limits included, empty and reversed ranges
    let p = s.read_raw(&n, &RawQuery::new(t(10), t(20), 10)).unwrap();
    assert_eq!(values(&p.values), [1.0, 2.0]);
    for q in [(11, 19), (20, 10)] {
        let p = s.read_raw(&n, &RawQuery::new(t(q.0), t(q.1), 10)).unwrap();
        assert!(p.values.is_empty() && !p.more);
    }
    // size limit: always at least one value
    let p = s.read_raw(&n, &all(10).max_bytes(1)).unwrap();
    assert_eq!((p.values.len(), p.more), (1, true));

    // updates
    let c = ctx("alice");
    let r = s
        .update(&n, UpdateMode::Insert, &[dv(15, 1.5), dv(10, 0.0)], &c)
        .unwrap();
    assert_eq!(r, [StatusCode::GOOD_ENTRY_INSERTED, StatusCode::BAD_ENTRY_EXISTS]);
    let r = s
        .update(&n, UpdateMode::Replace, &[dv(10, 1.1), dv(11, 0.0)], &c)
        .unwrap();
    assert_eq!(
        r,
        [StatusCode::GOOD_ENTRY_REPLACED, StatusCode::BAD_NO_ENTRY_EXISTS]
    );
    let r = s
        .update(&n, UpdateMode::Update, &[dv(10, 1.2), dv(40, 4.0)], &ctx("bob"))
        .unwrap();
    assert_eq!(
        r,
        [StatusCode::GOOD_ENTRY_REPLACED, StatusCode::GOOD_ENTRY_INSERTED]
    );
    let p = s.read_raw(&n, &all(10)).unwrap();
    assert_eq!(values(&p.values), [1.2, 1.5, 2.0, 3.0, 4.0]);
    // the replaced value hides others
    assert_ne!(p.values[0].status().info_bits() & HISTORIAN_EXTRA_DATA, 0);
    assert_eq!(p.values[1].status(), StatusCode::GOOD);

    // modified values, most recent modification first at a given time
    let m = s.read_modified(&n, &modified(10, false)).unwrap();
    let summary: Vec<_> = m
        .values
        .iter()
        .map(|m| {
            (
                values(std::slice::from_ref(&m.value))[0],
                m.info.update_type,
                m.info.user_name.as_str().to_owned(),
            )
        })
        .collect();
    let expected = [
        (1.1, HistoryUpdateType::Update, "bob"),
        (1.0, HistoryUpdateType::Replace, "alice"),
        (1.5, HistoryUpdateType::Insert, "alice"),
        (4.0, HistoryUpdateType::Insert, "bob"),
    ]
    .map(|(v, k, u)| (v, k, u.to_owned()));
    assert_eq!(summary, expected);
    // paging gives the same values, in both directions
    for descending in [false, true] {
        let mut q = modified(1, descending);
        let mut got = Vec::new();
        loop {
            let p = s.read_modified(&n, &q).unwrap();
            assert_eq!(p.values.len(), 1);
            got.extend(p.values);
            match p.next {
                Some(next) => q.after = Some(next),
                None => break,
            }
        }
        if descending {
            got.reverse();
        }
        assert_eq!(got, m.values);
    }

    // deletions
    let r = s.delete_at(&n, &[t(15), t(16)], &c).unwrap();
    assert_eq!(r, [StatusCode::GOOD, StatusCode::BAD_NO_ENTRY_EXISTS]);
    assert_eq!(s.delete_range(&n, t(20), t(30), false, &c).unwrap(), 2);
    let p = s.read_raw(&n, &all(10)).unwrap();
    assert_eq!(values(&p.values), [1.2, 4.0]);
    let m = s.read_modified(&n, &modified(100, false)).unwrap();
    let deleted = m
        .values
        .iter()
        .filter(|m| m.info.update_type == HistoryUpdateType::Delete);
    assert_eq!(deleted.count(), 3);
    assert_eq!(s.delete_range(&n, t(0), t(15), true, &c).unwrap(), 4);
    let p = s.read_raw(&n, &all(1)).unwrap();
    assert_eq!(p.values[0].status(), StatusCode::GOOD);
    // the other nodes are untouched
    assert_eq!(values(&s.read_raw(&node(2), &all(10)).unwrap().values), [100.0]);
    assert_eq!(s.delete_range(&node(9), t(0), t(15), true, &c).unwrap(), 0);
    assert_eq!(
        s.delete_at(&node(9), &[t(0)], &c).unwrap(),
        [StatusCode::BAD_NO_ENTRY_EXISTS]
    );
}

#[test]
fn memory_scenario() {
    scenario(&MemoryHistory::default());
}

#[test]
fn memory_retention() {
    let s = MemoryHistory::new(MemoryHistoryOptions {
        max_values: 3,
        max_modified: 2,
        ..Default::default()
    });
    let n = node(1);
    for i in 0..10 {
        s.append(&[(n.clone(), dv(i, i as f64))]).unwrap();
    }
    assert_eq!(values(&s.read_raw(&n, &all(9)).unwrap().values), [7.0, 8.0, 9.0]);
    // older than everything kept
    let c = ctx("");
    let r = s.update(&n, UpdateMode::Insert, &[dv(1, 1.0)], &c).unwrap();
    assert_eq!(r, [StatusCode::BAD_OUT_OF_RANGE]);
    for i in 0..5 {
        s.update(&n, UpdateMode::Replace, &[dv(8, f64::from(i))], &c)
            .unwrap();
    }
    assert_eq!(
        s.read_modified(&n, &modified(100, false)).unwrap().values.len(),
        2
    );

    // by size
    let s = MemoryHistory::new(MemoryHistoryOptions {
        max_bytes: 5_000,
        ..Default::default()
    });
    for i in 0..10 {
        s.append(&[(n.clone(), dv(i, "x".repeat(1_000)))]).unwrap();
    }
    assert_eq!(s.len(&n), 4);
    let r = s
        .update(&n, UpdateMode::Insert, &[dv(100, "x".repeat(6_000))], &c)
        .unwrap();
    assert_eq!(r, [StatusCode::BAD_OUT_OF_RANGE]);
    assert_eq!(s.len(&n), 4);

    // by age
    let s = MemoryHistory::new(MemoryHistoryOptions {
        max_age: Some(std::time::Duration::from_secs(60)),
        ..Default::default()
    });
    let now = DateTime::now().to_unix_millis();
    s.append(&[(n.clone(), dv(now - 120_000, 1.0)), (n.clone(), dv(now, 2.0))])
        .unwrap();
    assert_eq!(values(&s.read_raw(&n, &all(9)).unwrap().values), [2.0]);
}

#[cfg(feature = "sqlite")]
mod sqlite {
    use super::*;
    use opcua_rs_history::{SqliteHistory, SqliteHistoryOptions};
    use proptest::prelude::*;

    fn in_memory(o: SqliteHistoryOptions) -> SqliteHistory {
        SqliteHistory::open_in_memory(o).unwrap()
    }

    #[test]
    fn scenarios() {
        scenario(&in_memory(SqliteHistoryOptions::default()));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("history.db");
        scenario(&SqliteHistory::open(&path, SqliteHistoryOptions::default()).unwrap());
        // persisted
        let s = SqliteHistory::open(&path, SqliteHistoryOptions::default()).unwrap();
        assert_eq!(values(&s.read_raw(&node(1), &all(9)).unwrap().values), [1.2, 4.0]);
    }

    #[test]
    fn retention() {
        let s = in_memory(SqliteHistoryOptions {
            max_values: Some(5),
            max_modified: 2,
            retention_batch: 10,
            ..Default::default()
        });
        let n = node(1);
        for i in 0..100 {
            s.append(&[(n.clone(), dv(i, i as f64))]).unwrap();
        }
        assert!(s.read_raw(&n, &all(1000)).unwrap().values.len() < 16);
        s.delete_at(&n, &[t(99), t(98), t(97)], &ctx("")).unwrap();
        s.prune().unwrap();
        let p = s.read_raw(&n, &all(1000)).unwrap();
        assert_eq!(values(&p.values), [92.0, 93.0, 94.0, 95.0, 96.0]);
        assert_eq!(
            s.read_modified(&n, &modified(100, false)).unwrap().values.len(),
            2
        );

        let s = in_memory(SqliteHistoryOptions {
            max_age: Some(std::time::Duration::from_secs(60)),
            ..Default::default()
        });
        let now = DateTime::now().to_unix_millis();
        s.append(&[(n.clone(), dv(now - 120_000, 1.0)), (n.clone(), dv(now, 2.0))])
            .unwrap();
        assert_eq!(values(&s.read_raw(&n, &all(9)).unwrap().values), [2.0]);
        let r = s
            .update(&n, UpdateMode::Insert, &[dv(now - 120_000, 1.0)], &ctx(""))
            .unwrap();
        assert_eq!(r, [StatusCode::BAD_OUT_OF_RANGE]);
    }

    #[test]
    fn hostile_strings_and_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("h.db");
        let s = SqliteHistory::open(&path, SqliteHistoryOptions::default()).unwrap();
        let n = NodeId::string(1, "x'); DROP TABLE value; --");
        let user = "o'neil\"; DELETE FROM modified; --";
        s.append(&[(n.clone(), dv(1, 1.0))]).unwrap();
        s.update(&n, UpdateMode::Replace, &[dv(1, 2.0)], &ctx(user))
            .unwrap();
        assert_eq!(values(&s.read_raw(&n, &all(9)).unwrap().values), [2.0]);
        let m = s.read_modified(&n, &modified(100, false)).unwrap();
        assert_eq!(m.values[0].info.user_name.as_str(), user);
        // a damaged row is an error, not a panic
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute("UPDATE value SET data = x'FFFFFF'", []).unwrap();
        let e = s.read_raw(&n, &all(9)).unwrap_err();
        assert_eq!(e.status_code(), StatusCode::BAD_INTERNAL_ERROR);
        // a newer schema is refused
        c.pragma_update(None, "user_version", 99).unwrap();
        assert!(SqliteHistory::open(&path, SqliteHistoryOptions::default()).is_err());
    }

    #[derive(Debug, Clone)]
    enum Op {
        Append(i64, f64),
        Update(u8, Vec<(i64, f64)>),
        DeleteRange(i64, i64, bool),
        DeleteAt(Vec<i64>),
        Raw(i64, i64, bool, usize),
        Modified(i64, i64, bool, usize),
    }

    fn op() -> impl Strategy<Value = Op> {
        let time = 0i64..30;
        prop_oneof![
            (time.clone(), any::<f64>()).prop_map(|(t, v)| Op::Append(t, v)),
            (0u8..3, prop::collection::vec((time.clone(), -9.0..9.0), 0..6))
                .prop_map(|(m, v)| Op::Update(m, v)),
            (time.clone(), time.clone(), any::<bool>()).prop_map(|(a, b, m)| Op::DeleteRange(a, b, m)),
            prop::collection::vec(time.clone(), 0..4).prop_map(Op::DeleteAt),
            (time.clone(), time.clone(), any::<bool>(), 0usize..9)
                .prop_map(|(a, b, d, n)| Op::Raw(a, b, d, n)),
            (time.clone(), time, any::<bool>(), 1usize..9).prop_map(|(a, b, d, n)| Op::Modified(a, b, d, n)),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]
        /// Both back ends behave the same.
        #[test]
        fn memory_and_sqlite_agree(ops in prop::collection::vec(op(), 1..60)) {
            let a = MemoryHistory::default();
            let b = in_memory(SqliteHistoryOptions::default());
            let c = ctx("u");
            let n = node(1);
            let range = |from, to, descending, limit| RawQuery {
                descending,
                ..RawQuery::new(t(from), t(to), limit)
            };
            for o in ops {
                match o {
                    Op::Append(at, v) => {
                        let batch = [(n.clone(), dv(at, v))];
                        a.append(&batch).unwrap();
                        b.append(&batch).unwrap();
                    }
                    Op::Update(m, v) => {
                        let mode = [UpdateMode::Insert, UpdateMode::Replace, UpdateMode::Update][usize::from(m)];
                        let v: Vec<_> = v.into_iter().map(|(at, v)| dv(at, v)).collect();
                        prop_assert_eq!(a.update(&n, mode, &v, &c).unwrap(), b.update(&n, mode, &v, &c).unwrap());
                    }
                    Op::DeleteRange(from, to, m) => {
                        prop_assert_eq!(
                            a.delete_range(&n, t(from), t(to), m, &c).unwrap(),
                            b.delete_range(&n, t(from), t(to), m, &c).unwrap()
                        );
                    }
                    Op::DeleteAt(v) => {
                        let v: Vec<_> = v.into_iter().map(t).collect();
                        prop_assert_eq!(a.delete_at(&n, &v, &c).unwrap(), b.delete_at(&n, &v, &c).unwrap());
                    }
                    Op::Raw(from, to, descending, limit) => {
                        let q = range(from, to, descending, limit);
                        let (x, y) = (a.read_raw(&n, &q).unwrap(), b.read_raw(&n, &q).unwrap());
                        prop_assert_eq!(format!("{x:?}"), format!("{y:?}")); // NaN
                    }
                    Op::Modified(from, to, descending, limit) => {
                        let q = ModifiedQuery { range: range(from, to, descending, limit), after: None };
                        let (x, y) = (a.read_modified(&n, &q).unwrap(), b.read_modified(&n, &q).unwrap());
                        prop_assert_eq!(x.next.is_some(), y.next.is_some());
                        prop_assert_eq!(format!("{:?}", x.values), format!("{:?}", y.values));
                    }
                }
            }
        }
    }
}
